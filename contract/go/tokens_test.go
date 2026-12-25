package contract

import (
	"context"
	"testing"
	"time"

	"github.com/AzureAD/microsoft-authentication-library-for-go/apps/confidential"
	"github.com/coreos/go-oidc/v3/oidc"
)

type tokenClaims struct {
	Azp     string
	Azpacr  string
	Idtyp   string
	Oid     string
	Scp     *string
	Subject string `json:"sub"`
	Version string `json:"ver"`
}

// validated validates the token with nothing but the discovery document.
func validated(t *testing.T, own registration, token string) (*oidc.IDToken, tokenClaims) {
	t.Helper()
	provider, err := oidc.NewProvider(context.Background(), own.authority+"/v2.0")
	if err != nil {
		t.Fatal(err)
	}
	valid, err := provider.Verifier(&oidc.Config{ClientID: apiID}).Verify(context.Background(), token)
	if err != nil {
		t.Fatal(err)
	}
	var claims tokenClaims
	if err := valid.Claims(&claims); err != nil {
		t.Fatal(err)
	}
	return valid, claims
}

func TestClientGetsAnAppOnlyTokenThatALibraryValidatesFromDiscovery(t *testing.T) {
	own := newRegistration(t)
	for _, method := range []struct {
		name       string
		credential confidential.Credential
		azpacr     string
	}{
		{"secret", secretCredential(t, own.secret), "1"},
		{"certificate", own.certificate.credential(t), "2"},
	} {
		t.Run(method.name, func(t *testing.T) {
			result, err := own.client(t, method.credential).AcquireTokenByCredential(context.Background(), []string{scope})
			if err != nil {
				t.Fatal(err)
			}
			_, claims := validated(t, own, result.AccessToken)
			expected := tokenClaims{Azp: clientID, Azpacr: method.azpacr, Idtyp: "app", Oid: claims.Oid, Subject: claims.Oid, Version: "2.0"}
			if claims != expected || claims.Oid == "" {
				t.Errorf("the claims are %+v, expected %+v", claims, expected)
			}
		})
	}
}

func TestEmulatorOnlyTokenForTheDocumentedAPIHasTheIssuerAndTheLifetimeOfItsSettings(t *testing.T) {
	own := newTenant(t, "")
	before := time.Now()
	result, err := own.token(t)
	if err != nil {
		t.Fatal(err)
	}
	token, _ := validated(t, own.registration, result.AccessToken)
	if expected := emulator.base + "/" + own.id + "/v2.0"; token.Issuer != expected {
		t.Errorf("the issuer is %s, expected %s", token.Issuer, expected)
	}
	if lifetime := token.Expiry.Sub(token.IssuedAt); lifetime != 3900*time.Second {
		t.Errorf("exp is %s after iat", lifetime)
	}
	if left := result.ExpiresOn.Sub(before); left < 3599*time.Second || left > 3660*time.Second {
		t.Errorf("the client sees a lifetime of %s", left)
	}
}
