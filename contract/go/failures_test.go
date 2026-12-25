package contract

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"slices"
	"testing"

	msalerrors "github.com/AzureAD/microsoft-authentication-library-for-go/apps/errors"

	"github.com/AzureAD/microsoft-authentication-library-for-go/apps/confidential"
)

type refusal struct {
	Error      string
	ErrorCodes []int `json:"error_codes"`
	Claims     string
}

// refused returns the response that err holds and its HTTP status.
func refused(t *testing.T, err error) (int, refusal) {
	t.Helper()
	var call msalerrors.CallErr
	if !errors.As(err, &call) {
		t.Fatalf("not an answer of the server: %v", err)
	}
	var body refusal
	if err := json.NewDecoder(call.Resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	return call.Resp.StatusCode, body
}

func expectRefusal(t *testing.T, err error, status int, name string, codes ...int) {
	t.Helper()
	found, body := refused(t, err)
	if found != status || body.Error != name || !slices.Equal(body.ErrorCodes, codes) {
		t.Errorf("the answer is %d %+v, expected %d %s %v", found, body, status, name, codes)
	}
}

func TestWrongSecretIsRefused(t *testing.T) {
	own := newRegistration(t)
	own.secret = "not-the-secret"
	_, err := own.token(t)
	expectRefusal(t, err, 401, "invalid_client", 7000215)
}

func TestCertificateThatIsNotRegisteredIsRefused(t *testing.T) {
	client := newRegistration(t).client(t, newCertificate(t).credential(t))
	_, err := client.AcquireTokenByCredential(context.Background(), []string{scope})
	expectRefusal(t, err, 401, "invalid_client", 700027)
}

func TestEmulatorOnlySecretStopsWorkingWhenTheClockPassesItsEnd(t *testing.T) {
	own := newTenant(t, "2099-01-01T00:00:00Z")
	if _, err := own.token(t); err != nil {
		t.Fatal(err)
	}
	control(t, http.MethodPost, "/tenants/"+own.id+"/clock/advance", object{"seconds": 80 * 365 * 24 * 3600}, nil)
	_, err := own.token(t)
	expectRefusal(t, err, 401, "invalid_client", 7000222)
	own.expectStatuses(t, 200, 401)
}

func TestEmulatorOnlyFailingStatusReachesTheCallerAndIsNotRepeated(t *testing.T) {
	for _, status := range []int{429, 503} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			own := newTenant(t, "")
			own.inject(t, 2, object{"status": status, "retryAfter": 60})
			client := own.client(t, secretCredential(t, own.secret))
			for range 2 {
				_, err := client.AcquireTokenByCredential(context.Background(), []string{scope})
				expectRefusal(t, err, status, "temporarily_unavailable")
			}
			if _, err := own.token(t); err != nil {
				t.Fatal(err)
			}
			own.expectStatuses(t, status, status, 200)
		})
	}
}

func TestEmulatorOnlyDroppedConnectionReachesTheCallerAndIsNotRepeated(t *testing.T) {
	own := newTenant(t, "")
	own.inject(t, 1, object{"dropConnection": true})
	if _, err := own.token(t); !errors.Is(err, io.EOF) {
		t.Fatalf("not a closed connection: %v", err)
	}
	if _, err := own.token(t); err != nil {
		t.Fatal(err)
	}
	own.expectStatuses(t, 0, 200)
}

func TestEmulatorOnlyRetryWithTheChallengeOfARefusalSucceeds(t *testing.T) {
	challenge := object{"access_token": object{"nbf": object{"essential": true, "value": "1700000000"}}}
	text, err := json.Marshal(challenge)
	if err != nil {
		t.Fatal(err)
	}
	for name, options := range map[string][]confidential.Option{
		"without capabilities": nil,
		"with capabilities":    {confidential.WithClientCapabilities([]string{"cp1"})},
	} {
		t.Run(name, func(t *testing.T) {
			own := newTenant(t, "")
			own.inject(t, 1, object{"aadsts": 53003, "claims": string(text)})
			client := own.client(t, secretCredential(t, own.secret), options...)
			_, err := client.AcquireTokenByCredential(context.Background(), []string{scope})
			status, body := refused(t, err)
			var claims object
			if err := json.Unmarshal([]byte(body.Claims), &claims); err != nil {
				t.Fatal(err)
			}
			if status != 400 || !slices.Equal(body.ErrorCodes, []int{53003}) || !reflect.DeepEqual(claims, challenge) {
				t.Errorf("the answer is %d %+v", status, body)
			}
			_, err = client.AcquireTokenByCredential(context.Background(), []string{scope}, confidential.WithClaims(body.Claims))
			if err != nil {
				t.Fatal(err)
			}
			own.expectStatuses(t, 400, 200)
			if sent := own.tokenRequests(t)[1].Parameters; !slices.Contains(sent, "claims") {
				t.Errorf("the retry sent only %v", sent)
			}
		})
	}
}
