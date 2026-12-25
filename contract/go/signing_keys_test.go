package contract

import (
	"context"
	"net/http"
	"testing"

	"github.com/coreos/go-oidc/v3/oidc"
)

// One verifier keeps its key set over the rotations, as an API does.
func TestEmulatorOnlyVerifierWithACacheFollowsTheRotationOfTheSigningKeys(t *testing.T) {
	own := newTenant(t, "")
	provider, err := oidc.NewProvider(context.Background(), own.authority+"/v2.0")
	if err != nil {
		t.Fatal(err)
	}
	verifier := provider.Verifier(&oidc.Config{ClientID: apiID})
	verify := func(token string) error {
		_, err := verifier.Verify(context.Background(), token)
		return err
	}
	var tokens []string
	for rotation := range 3 {
		if rotation > 0 {
			control(t, http.MethodPost, "/tenants/"+own.id+"/signingKeys/rotate", object{}, nil)
		}
		result, err := own.token(t)
		if err != nil {
			t.Fatal(err)
		}
		tokens = append(tokens, result.AccessToken)
		if err := verify(result.AccessToken); err != nil {
			t.Fatalf("the new token after %d rotations: %v", rotation, err)
		}
		if rotation == 1 {
			if err := verify(tokens[0]); err != nil {
				t.Errorf("the first token after one rotation: %v", err)
			}
		}
	}
	if verify(tokens[0]) == nil {
		t.Error("the first token is still valid after two rotations")
	}
	if err := verify(tokens[1]); err != nil {
		t.Errorf("the second token after one more rotation: %v", err)
	}
}
