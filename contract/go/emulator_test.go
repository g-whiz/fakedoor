package contract

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/AzureAD/microsoft-authentication-library-for-go/apps/confidential"
	"github.com/google/uuid"
)

const (
	loginHost = "login.microsoftonline.com"
	clientID  = "11111111-2222-3333-4444-555555555555"
	apiID     = "66666666-7777-8888-9999-aaaaaaaaaaaa"
	scope     = "api://orders/.default"

	// Tests whose name starts with this use the emulator itself, so a real
	// tenant cannot run them.
	emulatorOnly = "TestEmulatorOnly"

	startTime = 20 * time.Second
)

// emulator is the process under test. TestMain starts it, unless
// FAKEDOOR_BASE_URL names one that already runs.
var emulator struct {
	mode    string
	base    string
	secrets []string
}

func TestMain(m *testing.M) {
	code, err := runTests(m)
	if err != nil {
		fmt.Fprintln(os.Stderr, "contract:", err)
		code = 1
	}
	os.Exit(code)
}

func runTests(m *testing.M) (code int, err error) {
	emulator.mode = os.Getenv("CONTRACT_MODE")
	if err := refuseTheRealService(emulator.mode); err != nil {
		return 1, err
	}
	if base := os.Getenv("FAKEDOOR_BASE_URL"); base != "" {
		emulator.base = base
		caFile := os.Getenv("FAKEDOOR_CA_FILE")
		if caFile == "" {
			return 1, fmt.Errorf("FAKEDOOR_BASE_URL needs FAKEDOOR_CA_FILE")
		}
		if err := os.Setenv("SSL_CERT_FILE", caFile); err != nil {
			return 1, err
		}
		return m.Run(), nil
	}
	directory, err := os.MkdirTemp("", "contract")
	if err != nil {
		return 1, err
	}
	defer os.RemoveAll(directory)
	caFile := filepath.Join(directory, "ca.pem")
	arguments := []string{"--ca-file", caFile, "--bind", "127.0.0.1:0"}
	if emulator.mode == "b" {
		arguments = []string{"--ca-file", caFile, "--bind", "127.0.0.1:443", "--base-url", "https://" + loginHost}
	}
	process := exec.Command(os.Getenv("FAKEDOOR_BINARY"), arguments...)
	var output bytes.Buffer
	process.Stderr = &output
	stdout, err := process.StdoutPipe()
	if err != nil {
		return 1, err
	}
	if err := process.Start(); err != nil {
		return 1, err
	}
	watchdog := time.AfterFunc(startTime, func() { _ = process.Process.Kill() })
	defer process.Process.Kill()
	reader := bufio.NewReader(stdout)
	line, err := reader.ReadString('\n')
	if err != nil {
		_ = process.Process.Kill()
		_ = process.Wait()
		return 1, fmt.Errorf("the emulator did not start: %w: %s", err, output.String())
	}
	watchdog.Stop()
	emulator.base = strings.TrimSpace(line)
	if err := os.Setenv("SSL_CERT_FILE", caFile); err != nil {
		return 1, err
	}

	code = m.Run()

	if err := process.Process.Signal(syscall.SIGTERM); err != nil {
		return 1, err
	}
	watchdog = time.AfterFunc(startTime, func() { _ = process.Process.Kill() })
	rest, err := io.ReadAll(reader)
	if err != nil {
		return 1, err
	}
	if err := process.Wait(); err != nil {
		return 1, fmt.Errorf("the emulator did not stop cleanly in %s: %w: %s", startTime, err, output.String())
	}
	watchdog.Stop()
	return code, checkOutput(string(rest) + output.String())
}

// refuseTheRealService fails unless no request for the login host can leave
// this computer.
func refuseTheRealService(mode string) error {
	var expected []string
	switch mode {
	case "a":
	case "b":
		expected = []string{cmp.Or(os.Getenv("FAKEDOOR_ADDRESS"), "127.0.0.1")}
	default:
		return fmt.Errorf("CONTRACT_MODE is %q and has to be a or b", mode)
	}
	found, _ := net.LookupHost(loginHost)
	if !slices.Equal(found, expected) {
		return fmt.Errorf("%s resolves to %v, and mode %s needs %v", loginHost, found, mode, expected)
	}
	return nil
}

func checkOutput(output string) error {
	for _, secret := range emulator.secrets {
		if strings.Contains(output, secret) {
			return fmt.Errorf("the process output holds a secret")
		}
	}
	asked := strings.Contains(output, "/common/discovery/instance")
	if len(emulator.secrets) > 0 && asked != (emulator.mode == "b") {
		return fmt.Errorf("instance discovery in mode %s: %t", emulator.mode, asked)
	}
	return nil
}

// control sends one request to the control API and decodes the answer into
// result, unless that is nil. Only a test whose name says so can use it.
func control(t *testing.T, method, path string, body, result any) {
	t.Helper()
	if !strings.HasPrefix(t.Name(), emulatorOnly) {
		t.Fatalf("a test that uses the emulator itself has a name that starts with %s", emulatorOnly)
	}
	callControl(t, method, path, body, result)
}

func callControl(t *testing.T, method, path string, body, result any) {
	t.Helper()
	var content io.Reader
	if body != nil {
		text, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		content = bytes.NewReader(text)
	}
	request, err := http.NewRequest(method, emulator.base+"/_fakedoor/v1"+path, content)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	text, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode >= 300 {
		t.Fatalf("%s %s: %s: %s", method, path, response.Status, text)
	}
	if result != nil {
		if err := json.Unmarshal(text, result); err != nil {
			t.Fatal(err)
		}
	}
}

// certificate is self-signed and exists only for one run.
type certificate struct {
	key  crypto.PrivateKey
	x509 *x509.Certificate
}

func newCertificate(t *testing.T) certificate {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "contract test"},
		NotBefore:    time.Now().Add(-5 * time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return certificate{key: key, x509: parsed}
}

func (c certificate) credential(t *testing.T) confidential.Credential {
	t.Helper()
	credential, err := confidential.NewCredFromCert([]*x509.Certificate{c.x509}, c.key)
	if err != nil {
		t.Fatal(err)
	}
	return credential
}

// registration is a client application and an API in one tenant, which a real
// tenant can also have.
type registration struct {
	authority   string
	options     []confidential.Option
	secret      string
	certificate certificate
}

func secretCredential(t *testing.T, secret string) confidential.Credential {
	t.Helper()
	credential, err := confidential.NewCredFromSecret(secret)
	if err != nil {
		t.Fatal(err)
	}
	return credential
}

// client makes a client, which has nothing in its cache.
func (r registration) client(t *testing.T, credential confidential.Credential, options ...confidential.Option) confidential.Client {
	t.Helper()
	client, err := confidential.New(r.authority, clientID, credential, append(slices.Clone(r.options), options...)...)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

// token asks for a token with the secret and a new client.
func (r registration) token(t *testing.T) (confidential.AuthResult, error) {
	t.Helper()
	return r.client(t, secretCredential(t, r.secret)).AcquireTokenByCredential(context.Background(), []string{scope})
}

type object = map[string]any

type tenant struct {
	registration
	id string
}

func newRegistration(t *testing.T) registration {
	t.Helper()
	return createTenant(t, "").registration
}

func newTenant(t *testing.T, secretEnd string) tenant {
	t.Helper()
	if !strings.HasPrefix(t.Name(), emulatorOnly) {
		t.Fatalf("a test that uses the emulator itself has a name that starts with %s", emulatorOnly)
	}
	return createTenant(t, secretEnd)
}

func createTenant(t *testing.T, secretEnd string) tenant {
	t.Helper()
	owned := newCertificate(t)
	id, secret := uuid.NewString(), "secret-"+uuid.NewString()
	emulator.secrets = append(emulator.secrets, secret)
	password := object{"secretText": secret}
	if secretEnd != "" {
		password["endDateTime"] = secretEnd
	}
	text, err := os.ReadFile("../registration.json")
	if err != nil {
		t.Fatal(err)
	}
	var body object
	if err := json.Unmarshal(text, &body); err != nil {
		t.Fatal(err)
	}
	key := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: owned.x509.Raw})
	body["id"] = id
	client := body["applications"].([]any)[0].(object)
	client["passwordCredentials"] = []object{password}
	client["keyCredentials"] = []object{{"key": string(key)}}
	callControl(t, http.MethodPost, "/tenants", body, nil)
	var options []confidential.Option
	if emulator.mode == "a" {
		options = []confidential.Option{confidential.WithInstanceDiscovery(false)}
	}
	authority, err := url.JoinPath(emulator.base, id)
	if err != nil {
		t.Fatal(err)
	}
	return tenant{registration{authority, options, secret, owned}, id}
}

func (own tenant) inject(t *testing.T, count int, outcome object) {
	t.Helper()
	fault := object{"match": object{"endpoint": "token"}, "count": count, "outcome": outcome}
	control(t, http.MethodPost, "/tenants/"+own.id+"/faults", fault, nil)
}

// grant gives the client the scopes of each resource for every user.
func (own tenant) grant(t *testing.T, scopes map[string]string) {
	t.Helper()
	own.grantTo(t, clientID, scopes)
}

// grantTo gives an application the scopes of each resource for every user.
func (own tenant) grantTo(t *testing.T, client string, scopes map[string]string) {
	t.Helper()
	path := "/tenants/" + own.id
	var principals struct{ Value []struct{ AppID, ID string } }
	control(t, http.MethodGet, path+"/servicePrincipals", nil, &principals)
	ids := map[string]string{}
	for _, principal := range principals.Value {
		ids[principal.AppID] = principal.ID
	}
	for resource, scope := range scopes {
		control(t, http.MethodPost, path+"/oauth2PermissionGrants", object{
			"clientId": ids[client], "resourceId": ids[resource], "consentType": "AllPrincipals", "scope": scope,
		}, nil)
	}
}

type logEntry struct {
	Path       string
	Status     int
	Parameters []string
}

// tokenRequests returns the entries of the request log for the token
// endpoint. The status is 0 when a fault dropped the connection.
func (own tenant) tokenRequests(t *testing.T) []logEntry {
	t.Helper()
	var log struct{ Value []logEntry }
	control(t, http.MethodGet, "/tenants/"+own.id+"/requests", nil, &log)
	return slices.DeleteFunc(log.Value, func(entry logEntry) bool { return !strings.HasSuffix(entry.Path, "/token") })
}

func (own tenant) expectStatuses(t *testing.T, expected ...int) {
	t.Helper()
	var found []int
	for _, entry := range own.tokenRequests(t) {
		found = append(found, entry.Status)
	}
	if !slices.Equal(found, expected) {
		t.Errorf("the request log has the statuses %v, expected %v", found, expected)
	}
}
