package contract

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/AzureAD/microsoft-authentication-library-for-go/apps/confidential"
)

// signedIn returns a tenant, a client in it, and the tokens of a sign-in for Microsoft Graph.
func signedIn(t *testing.T) (tenant, confidential.Client, confidential.AuthResult) {
	t.Helper()
	own := newTenant(t, "")
	own.grant(t, map[string]string{apiID: "read", graphID: "openid profile offline_access User.Read"})
	client := own.client(t, secretCredential(t, own.secret))
	verifier := newVerifier()
	browser := newBrowser(t)
	browser.open(t, authCodeURL(t, client, verifier, "User.Read", "openid", "profile", "offline_access"))
	browser.press(t, "sign-in", user)
	code := browser.parameters(t).Get("code")
	result, err := client.AcquireTokenByAuthCode(context.Background(), code, redirectURI, []string{"User.Read"}, confidential.WithChallenge(verifier))
	if err != nil {
		t.Fatal(err)
	}
	emulator.secrets = append(emulator.secrets, code, result.AccessToken)
	return own, client, result
}

func TestEmulatorOnlyClientAcceptsTheAnswerToEverySpellingOfAScope(t *testing.T) {
	_, client, first := signedIn(t)
	for _, scopes := range [][]string{
		{readScope, apiID + "/read"},
		{"api://orders/.default", apiID + "/.default"},
	} {
		result, err := client.AcquireTokenSilent(context.Background(), scopes, confidential.WithSilentAccount(first.Account))
		if err != nil {
			t.Errorf("a refresh for %v gives %v", scopes, err)
			continue
		}
		for _, scope := range scopes {
			if !slices.Contains(result.GrantedScopes, scope) {
				t.Errorf("a refresh for %v grants %v", scopes, result.GrantedScopes)
			}
		}
		emulator.secrets = append(emulator.secrets, result.AccessToken)
	}
}

func TestEmulatorOnlyClientRefreshesSilentlyForAnotherResourceUntilTheSessionsAreRevoked(t *testing.T) {
	own, client, first := signedIn(t)
	silent := func(scope string) (confidential.AuthResult, error) {
		return client.AcquireTokenSilent(context.Background(), []string{scope}, confidential.WithSilentAccount(first.Account))
	}
	second, err := silent(readScope)
	if err != nil {
		t.Fatal(err)
	}
	expectSignedIn(t, own, second)
	entries := own.tokenRequests(t)
	if len(entries) != 2 || !slices.Contains(entries[1].Parameters, "refresh_token") {
		t.Errorf("the token requests are %+v", entries)
	}

	path := "/tenants/" + own.id
	var users struct{ Value []struct{ ID string } }
	control(t, http.MethodGet, path+"/users", nil, &users)
	control(t, http.MethodPost, path+"/users/"+users.Value[0].ID+"/revokeSignInSessions", object{}, nil)
	if _, err := silent(apiID + "/read"); err == nil || !strings.Contains(err.Error(), "AADSTS50173") {
		t.Errorf("after the revocation, a refresh gives %v", err)
	}
	emulator.secrets = append(emulator.secrets, second.AccessToken)
}
