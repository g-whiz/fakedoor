package contract

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/AzureAD/microsoft-authentication-library-for-go/apps/confidential"
	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/google/uuid"
)

const (
	graphID     = "00000003-0000-0000-c000-000000000000"
	redirectURI = "https://app.example/callback"
	user        = "ada@alpha.test"
	readScope   = "api://orders/read"
)

var (
	formAction  = regexp.MustCompile(`<form method="post" action="([^"]*)">`)
	hiddenField = regexp.MustCompile(`<input type="hidden" name="([^"]*)" value="([^"]*)">`)
	userLabel   = regexp.MustCompile(`<label for="user-([^"]*)">([^<]*)</label>`)
)

// browser runs no scripts and stops at the first redirect.
type browser struct {
	client *http.Client
	answer *http.Response
	page   string
}

func newBrowser(t *testing.T) *browser {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	stop := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &browser{client: &http.Client{Jar: jar, CheckRedirect: stop}}
}

func (b *browser) send(t *testing.T, answer *http.Response, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	defer answer.Body.Close()
	text, err := io.ReadAll(answer.Body)
	if err != nil {
		t.Fatal(err)
	}
	if answer.StatusCode >= 400 {
		t.Fatalf("%s: %s", answer.Status, text)
	}
	b.answer, b.page = answer, string(text)
}

func (b *browser) open(t *testing.T, address string) {
	t.Helper()
	answer, err := b.client.Get(address)
	b.send(t, answer, err)
}

// press submits the form of the page with a button, and with the account if
// there is one.
func (b *browser) press(t *testing.T, button, account string) {
	t.Helper()
	action := formAction.FindStringSubmatch(b.page)
	if action == nil || !strings.Contains(b.page, `value="`+button+`"`) {
		t.Fatalf("the page has no button %s: %s", button, b.page)
	}
	fields := url.Values{"action": {button}}
	for _, field := range hiddenField.FindAllStringSubmatch(b.page, -1) {
		fields.Set(field[1], html.UnescapeString(field[2]))
	}
	for _, label := range userLabel.FindAllStringSubmatch(b.page, -1) {
		if account != "" && strings.Contains(label[2], account) {
			fields.Set("user", label[1])
		}
	}
	address, err := b.answer.Request.URL.Parse(html.UnescapeString(action[1]))
	if err != nil {
		t.Fatal(err)
	}
	answer, err := b.client.PostForm(address.String(), fields)
	b.send(t, answer, err)
}

// parameters returns what the application receives at its redirect URI.
func (b *browser) parameters(t *testing.T) url.Values {
	t.Helper()
	location, err := b.answer.Location()
	if err != nil {
		t.Fatalf("%v: %s", err, b.page)
	}
	if address, _, _ := strings.Cut(location.String(), "?"); address != redirectURI {
		t.Fatalf("the browser goes to %s", address)
	}
	return location.Query()
}

// authCodeURL returns the address that starts a sign-in with PKCE.
func authCodeURL(t *testing.T, client confidential.Client, verifier string, scopes ...string) string {
	t.Helper()
	address, err := client.AuthCodeURL(context.Background(), clientID, redirectURI, scopes)
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256([]byte(verifier))
	challenge := url.Values{
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(hash[:])},
		"code_challenge_method": {"S256"},
	}
	return address + "&" + challenge.Encode()
}

func newVerifier() string {
	return uuid.NewString() + uuid.NewString()
}

// expectSignedIn checks the result of a sign-in, whose ID token it validates.
func expectSignedIn(t *testing.T, own tenant, result confidential.AuthResult) {
	t.Helper()
	if !slices.Contains(result.GrantedScopes, readScope) || len(result.DeclinedScopes) > 0 {
		t.Errorf("granted %v and declined %v", result.GrantedScopes, result.DeclinedScopes)
	}
	if result.Account.PreferredUsername != user {
		t.Errorf("the account is %q", result.Account.PreferredUsername)
	}
	_, claims := validated(t, own.registration, result.AccessToken)
	if claims.Scp == nil || *claims.Scp != "read" || claims.Azpacr != "1" {
		t.Errorf("the claims are %+v", claims)
	}
	provider, err := oidc.NewProvider(context.Background(), own.authority+"/v2.0")
	if err != nil {
		t.Fatal(err)
	}
	verifier := provider.Verifier(&oidc.Config{ClientID: clientID})
	if _, err := verifier.Verify(context.Background(), result.IDToken.RawToken); err != nil {
		t.Error(err)
	}
}

func TestEmulatorOnlyPersonSignsInOnTheLoginPageAndTheClientAcceptsTheTokens(t *testing.T) {
	own := newTenant(t, "")
	client := own.client(t, secretCredential(t, own.secret))
	verifier := newVerifier()
	browser := newBrowser(t)
	browser.open(t, authCodeURL(t, client, verifier, readScope, "openid", "profile"))
	browser.press(t, "sign-in", user)
	browser.press(t, "accept", "")
	code := browser.parameters(t).Get("code")
	redeem := func(challenge string) (confidential.AuthResult, error) {
		return client.AcquireTokenByAuthCode(context.Background(), code, redirectURI, []string{readScope}, confidential.WithChallenge(challenge))
	}
	if _, err := redeem(newVerifier()); err == nil || !strings.Contains(err.Error(), "AADSTS501481") {
		t.Errorf("a wrong verifier gives %v", err)
	}
	result, err := redeem(verifier)
	if err != nil {
		t.Fatal(err)
	}
	expectSignedIn(t, own, result)
	silent, err := client.AcquireTokenSilent(context.Background(), []string{readScope}, confidential.WithSilentAccount(result.Account))
	if err != nil {
		t.Fatal(err)
	}
	if silent.AccessToken != result.AccessToken {
		t.Error("the cache does not return the token")
	}
	own.expectStatuses(t, http.StatusBadRequest, http.StatusOK)
	emulator.secrets = append(emulator.secrets, code, verifier, result.AccessToken, result.IDToken.RawToken)
}

func TestEmulatorOnlyAutoApproveSignsInWithoutAPageOnceTheScopesAreGranted(t *testing.T) {
	own := newTenant(t, "")
	path := "/tenants/" + own.id
	control(t, http.MethodPatch, path+"/applications/"+clientID, object{"autoApproveUser": user}, nil)
	client := own.client(t, secretCredential(t, own.secret))
	verifier := newVerifier()
	address := authCodeURL(t, client, verifier, readScope, "openid", "profile")
	browser := newBrowser(t)
	browser.open(t, address)
	if answer := browser.parameters(t); !strings.HasPrefix(answer.Get("error_description"), "AADSTS65001: ") {
		t.Errorf("without a grant, the client gets %v", answer)
	}

	var principals struct{ Value []struct{ AppID, ID string } }
	control(t, http.MethodGet, path+"/servicePrincipals", nil, &principals)
	ids := map[string]string{}
	for _, principal := range principals.Value {
		ids[principal.AppID] = principal.ID
	}
	for resource, scope := range map[string]string{apiID: "read", graphID: "openid profile"} {
		control(t, http.MethodPost, path+"/oauth2PermissionGrants", object{
			"clientId": ids[clientID], "resourceId": ids[resource], "consentType": "AllPrincipals", "scope": scope,
		}, nil)
	}
	browser.open(t, address)
	code := browser.parameters(t).Get("code")
	result, err := client.AcquireTokenByAuthCode(context.Background(), code, redirectURI, []string{readScope}, confidential.WithChallenge(verifier))
	if err != nil {
		t.Fatal(err)
	}
	expectSignedIn(t, own, result)
}
