package contract

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/AzureAD/microsoft-authentication-library-for-go/apps/confidential"
	"github.com/coreos/go-oidc/v3/oidc"
)

const (
	billingID = "77777777-8888-4999-8aaa-bbbbbbbbbbbb"
	archiveID = "88888888-9999-4aaa-8bbb-cccccccccccc"
	apiSecret = "secret-of-every-api"
)

// addAPIs lets the API of the tenant call Billing, and Billing call Archive.
func (own tenant) addAPIs(t *testing.T) {
	t.Helper()
	emulator.secrets = append(emulator.secrets, apiSecret)
	path := "/tenants/" + own.id
	credentials := []object{{"secretText": apiSecret}}
	control(t, http.MethodPatch, path+"/applications/"+apiID, object{"passwordCredentials": credentials}, nil)
	for id, name := range map[string]string{billingID: "billing", archiveID: "archive"} {
		control(t, http.MethodPost, path+"/applications", object{
			"appId": id, "displayName": name, "identifierUris": []string{"api://" + name}, "passwordCredentials": credentials,
			"api": object{"requestedAccessTokenVersion": 2, "oauth2PermissionScopes": []object{{"value": "read"}}},
		}, nil)
		control(t, http.MethodPost, path+"/servicePrincipals", object{"appId": id}, nil)
	}
	own.grantTo(t, apiID, map[string]string{billingID: "read", graphID: "openid profile offline_access"})
	own.grantTo(t, billingID, map[string]string{archiveID: "read"})
}

func (own tenant) apiClient(t *testing.T, id string) confidential.Client {
	t.Helper()
	client, err := confidential.New(own.authority, id, secretCredential(t, apiSecret), own.options...)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func TestEmulatorOnlyChainOfAPIsKeepsTheUserAndUsesTheCacheOfEachAPI(t *testing.T) {
	own, client, first := signedIn(t)
	own.addAPIs(t)
	start, err := client.AcquireTokenSilent(context.Background(), []string{readScope}, confidential.WithSilentAccount(first.Account))
	if err != nil {
		t.Fatal(err)
	}
	_, expected := validated(t, own.registration, start.AccessToken)
	provider, err := oidc.NewProvider(context.Background(), own.authority+"/v2.0")
	if err != nil {
		t.Fatal(err)
	}
	assertion := start.AccessToken
	for _, hop := range []struct{ caller, api, scope string }{
		{apiID, billingID, "api://billing/read"},
		{billingID, archiveID, "api://archive/read"},
	} {
		caller := own.apiClient(t, hop.caller)
		result, err := caller.AcquireTokenOnBehalfOf(context.Background(), assertion, []string{hop.scope})
		if err != nil {
			t.Fatal(err)
		}
		valid, err := provider.Verifier(&oidc.Config{ClientID: hop.api}).Verify(context.Background(), result.AccessToken)
		if err != nil {
			t.Fatal(err)
		}
		var claims struct{ Azp, Oid, Tid string }
		if err := valid.Claims(&claims); err != nil {
			t.Fatal(err)
		}
		if claims.Azp != hop.caller || claims.Oid != expected.Oid || claims.Tid != own.id {
			t.Errorf("the token for %s has the claims %+v", hop.scope, claims)
		}
		count := len(own.tokenRequests(t))
		again, err := caller.AcquireTokenOnBehalfOf(context.Background(), assertion, []string{hop.scope})
		if err != nil || again.AccessToken != result.AccessToken || len(own.tokenRequests(t)) != count {
			t.Errorf("the cache does not return the token for %s: %v", hop.scope, err)
		}
		assertion = result.AccessToken
		emulator.secrets = append(emulator.secrets, assertion)
	}
	emulator.secrets = append(emulator.secrets, start.AccessToken)

	_, err = own.apiClient(t, apiID).AcquireTokenOnBehalfOf(context.Background(), assertion, []string{"api://billing/read"})
	if err == nil || !strings.Contains(err.Error(), "AADSTS500131") {
		t.Errorf("a token for another API gives %v", err)
	}
}
