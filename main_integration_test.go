//go:build integration

package id1

// Live end-to-end integration test for the id1 entrypoint. The standard `go test ./...`
// CANNOT compile main.go_ (the `.go_` suffix hides it from the toolchain; the Dockerfile
// copies it into main-module/ and builds that committed module), so unit tests never exercise
// main()'s config resolution or the TLS-mode branch. This test builds the real binary
// exactly as the Dockerfile does, then runs it in BOTH mTLS modes on temp ports + temp
// DBPATHs and asserts /pub/jwks.json serves an RSA key. It is the regression guard for
// ResolveConfig (PORT/DBPATH must come from the environment) and the http-vs-https
// server branch.
//
// Gated behind the `integration` build tag so the default `go test ./...` (and the
// pre-commit hook) skip it. Run it with:
//
//	set -a && source .env.test && set +a && go test -tags=integration -run TestID1 -v
//	# or: pixi run -m apps/id1/pixi.toml test-integration

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestID1ServesJWKSInBothTLSModes(t *testing.T) {
	bin := buildID1Binary(t, "")

	t.Run("mtls_disabled_serves_over_http", func(t *testing.T) {
		port := freePort(t)
		startID1(t, bin, map[string]string{
			"PORT":         port,
			"DBPATH":       t.TempDir(),
			"MTLS_ENABLED": "false",
			"ENV":          "test",
		})
		client := &http.Client{Timeout: 3 * time.Second}
		assertJWKSHasRSAKey(t, client, "http://127.0.0.1:"+port+"/pub/jwks.json")
		assertStatus(t, client, "http://127.0.0.1:"+port+"/health", http.StatusOK)
	})

	t.Run("mtls_enabled_serves_over_https", func(t *testing.T) {
		port := freePort(t)
		certFile, keyFile := selfSignedCert(t)
		startID1(t, bin, map[string]string{
			"PORT":         port,
			"DBPATH":       t.TempDir(),
			"MTLS_ENABLED": "true",
			"SSL_CERTFILE": certFile,
			"SSL_KEYFILE":  keyFile,
			"SSL_CA_CERTS": certFile,
			"ENV":          "test",
		})
		// Self-signed server cert -> skip verification; client cert is optional
		// (ClientAuth=VerifyClientCertIfGiven), so a certless client reaches /pub/jwks.json.
		httpsClient := &http.Client{
			Timeout: 3 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // test-only self-signed cert
			},
		}
		assertJWKSHasRSAKey(t, httpsClient, "https://127.0.0.1:"+port+"/pub/jwks.json")
		// Plain HTTP against the TLS port must NOT succeed.
		if resp, err := (&http.Client{Timeout: 2 * time.Second}).Get("http://127.0.0.1:" + port + "/pub/jwks.json"); err == nil {
			defer resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				t.Fatalf("plain HTTP on the TLS port returned 200; TLS not enforced")
			}
		}
	})
}

// TestID1MintsRequireBuildTags builds the real main.go_ in the three shapes that
// actually get deployed and asserts both anonymous mints against each:
//
//   - bare (no tags): the annot8r_id1 shape. It has no ORCID, no browser, no
//     Traefik route list, and no rate-limited proxy in front of it, so it must
//     carry NEITHER mint, in every environment - this is the security property
//     the `curatoriumdemo` tag exists to guarantee.
//   - curatoriumdemo only: Curatorium's production shape. The demo mint is
//     production surface (the four demo pages depend on it via the frontend's
//     rate-limited proxy) so it must be present in every environment; the
//     arbitrary-ORCID mint must still be absent.
//   - testmint,curatoriumdemo: Curatorium's dev/test shape. Both mints present,
//     with the arbitrary-ORCID one still gated by ENV at registration time.
//
// Non-reachability of either mint from the internet is otherwise a route-list
// property of Curatorium's own deployment (Traefik + next.config.mjs), not a
// binary property - this test is what proves the binary-level half holds.
func TestID1MintsRequireBuildTags(t *testing.T) {
	bareBin := buildID1Binary(t, "")
	curatoriumProdBin := buildID1Binary(t, "curatoriumdemo")
	curatoriumDevTestBin := buildID1Binary(t, "testmint,curatoriumdemo")

	cases := []struct {
		name           string
		bin            string
		env            string
		wantTestUser   int
		wantUnauthDemo int
	}{
		{"bare_prod_env", bareBin, "prod", http.StatusNotFound, http.StatusNotFound},
		{"bare_test_env", bareBin, "test", http.StatusNotFound, http.StatusNotFound},
		{"curatorium_prod_shape_prod_env", curatoriumProdBin, "prod", http.StatusNotFound, http.StatusOK},
		{"curatorium_prod_shape_test_env", curatoriumProdBin, "test", http.StatusNotFound, http.StatusOK},
		{"curatorium_devtest_shape_prod_env", curatoriumDevTestBin, "prod", http.StatusNotFound, http.StatusOK},
		// Registered but gated: the mint answers 401 until the secret header is presented.
		{"curatorium_devtest_shape_test_env", curatoriumDevTestBin, "test", http.StatusUnauthorized, http.StatusOK},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			port := freePort(t)
			startID1(t, tc.bin, map[string]string{
				"PORT":            port,
				"DBPATH":          t.TempDir(),
				"MTLS_ENABLED":    "false",
				"ENV":             tc.env,
				"ORCID_DEMO_USER": requireDemoUserSetting(t),
				// The per-site opt-in and secret; a testmint binary in dev/test halts without them.
				"ID1_TEST_MINT":        "on",
				"ID1_TEST_MINT_SECRET": integrationTestMintSecret,
			})
			client := &http.Client{Timeout: 3 * time.Second}
			// /pub/jwks.json is registered in every env; polling it confirms readiness,
			// by which point the (un)registered mint routes are already decided.
			assertJWKSHasRSAKey(t, client, "http://127.0.0.1:"+port+"/pub/jwks.json")
			assertStatus(t, client, "http://127.0.0.1:"+port+"/auth/test_user", tc.wantTestUser)
			assertStatus(t, client, "http://127.0.0.1:"+port+"/auth/unauth_demo", tc.wantUnauthDemo)
			if tc.wantTestUser == http.StatusUnauthorized {
				assertStatusWithHeader(t, client, "http://127.0.0.1:"+port+"/auth/test_user?orcid=0000-0000-0000-0028", "X-ID1-Test-Mint-Secret", integrationTestMintSecret, http.StatusOK)
				assertStatusWithHeader(t, client, "http://127.0.0.1:"+port+"/auth/test_user?orcid=0000-0000-0000-0028", "X-ID1-Test-Mint-Secret", "wrong", http.StatusUnauthorized)
			}
		})
	}
}

// The two /internal/nc-* endpoints live only in main.go_, which `go test ./...`
// cannot compile, so their registration - which path, which method, and the
// refuse-to-register branch when the internal secret is empty - has no unit
// coverage at all. This is the only layer that can assert it.
func TestID1NcEndpointRegistration(t *testing.T) {
	bin := buildID1Binary(t, "")

	// A hex-encoded 32-byte key, the shape NC_DERIVATION_KEY carries.
	const derivationKeyHex = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"

	t.Run("registered_when_both_secrets_present", func(t *testing.T) {
		port := freePort(t)
		startID1(t, bin, map[string]string{
			"PORT":                             port,
			"DBPATH":                           t.TempDir(),
			"MTLS_ENABLED":                     "false",
			"ENV":                              "test",
			"NC_DERIVATION_KEY":                derivationKeyHex,
			"ID1_INTERNAL_SECRET":              "integration-secret",
			"NEXTCLOUD_URL":                    "http://127.0.0.1:" + freePort(t),
			"NC_PROVISIONER_USER":              ncProvisionerTestUser,
			"NC_PROVISIONER_READ_APP_PASSWORD": "integration-read-token",
		})
		client := &http.Client{Timeout: 3 * time.Second}
		base := "http://127.0.0.1:" + port
		assertJWKSHasRSAKey(t, client, base+"/pub/jwks.json")

		// Registered and gated: no header means 401 from the handler, not 404
		// from the KV catch-all.
		assertStatus(t, client, base+"/internal/nc-token?orcid=0000-0000-0000-0108", http.StatusUnauthorized)
		assertNcStatus(t, client, "POST", base+"/internal/nc-provision?orcid=0000-0000-0000-0108", "", http.StatusUnauthorized)

		// Each handler is registered at its OWN path with its OWN method gate.
		// These are what catch the two paths being swapped.
		assertNcStatus(t, client, "POST", base+"/internal/nc-token?orcid=0000-0000-0000-0108", "integration-secret", http.StatusMethodNotAllowed)
		assertNcStatus(t, client, "GET", base+"/internal/nc-provision?orcid=0000-0000-0000-0108", "integration-secret", http.StatusMethodNotAllowed)
	})

	t.Run("not_registered_when_internal_secret_is_empty", func(t *testing.T) {
		port := freePort(t)
		startID1(t, bin, map[string]string{
			"PORT":                port,
			"DBPATH":              t.TempDir(),
			"MTLS_ENABLED":        "false",
			"ENV":                 "test",
			"NC_DERIVATION_KEY":   derivationKeyHex,
			"ID1_INTERNAL_SECRET": "",
		})
		client := &http.Client{Timeout: 3 * time.Second}
		base := "http://127.0.0.1:" + port
		assertJWKSHasRSAKey(t, client, base+"/pub/jwks.json")

		// Unrouted: both fall through to the KV catch-all, which answers 404
		// for an unknown id.
		assertStatus(t, client, base+"/internal/nc-token?orcid=0000-0000-0000-0108", http.StatusNotFound)
		assertNcStatus(t, client, "POST", base+"/internal/nc-provision?orcid=0000-0000-0000-0108", "", http.StatusNotFound)
	})

	// A key that is not hex used to abort the process, which under Kubernetes
	// is a crash-loop that also takes ORCID login, JWKS and the sovereign-key
	// surface down. The Nextcloud endpoints must be the only casualty.
	t.Run("survives_a_derivation_key_that_is_not_hex", func(t *testing.T) {
		port := freePort(t)
		startID1(t, bin, map[string]string{
			"PORT":                port,
			"DBPATH":              t.TempDir(),
			"MTLS_ENABLED":        "false",
			"ENV":                 "test",
			"NC_DERIVATION_KEY":   "this-is-not-hex",
			"ID1_INTERNAL_SECRET": "integration-secret",
		})
		client := &http.Client{Timeout: 3 * time.Second}
		base := "http://127.0.0.1:" + port

		// The process is still serving: a crash-loop never answers this.
		assertJWKSHasRSAKey(t, client, base+"/pub/jwks.json")
		assertStatus(t, client, base+"/health", http.StatusOK)

		// The two Nextcloud endpoints are unrouted rather than registered with
		// a partially-decoded key.
		assertStatus(t, client, base+"/internal/nc-token?orcid=0000-0000-0000-0108", http.StatusNotFound)
		assertNcStatus(t, client, "POST", base+"/internal/nc-provision?orcid=0000-0000-0000-0108", "integration-secret", http.StatusNotFound)
	})

	// A key that is valid hex but shorter than the provisioned 32 bytes gets
	// the same answer as one that does not decode at all: it cannot produce the
	// passwords the rotation script computes, so the endpoints stay unrouted
	// rather than register with a weakened key.
	t.Run("does_not_register_a_short_but_valid_hex_key", func(t *testing.T) {
		port := freePort(t)
		startID1(t, bin, map[string]string{
			"PORT":                port,
			"DBPATH":              t.TempDir(),
			"MTLS_ENABLED":        "false",
			"ENV":                 "test",
			"NC_DERIVATION_KEY":   "deadbeef", // valid hex, 4 bytes
			"ID1_INTERNAL_SECRET": "integration-secret",
		})
		client := &http.Client{Timeout: 3 * time.Second}
		base := "http://127.0.0.1:" + port

		assertJWKSHasRSAKey(t, client, base+"/pub/jwks.json")
		assertStatus(t, client, base+"/health", http.StatusOK)

		assertStatus(t, client, base+"/internal/nc-token?orcid=0000-0000-0000-0108", http.StatusNotFound)
		assertNcStatus(t, client, "POST", base+"/internal/nc-provision?orcid=0000-0000-0000-0108", "integration-secret", http.StatusNotFound)
	})
}

// TestID1NcReadCredentialAtBoot pins the startup check of the provisioning account's READ app
// password. The check lives in main.go_, which `go test ./...` cannot compile, so this tier is the
// only one that can assert the process actually stops (an empty token or a refusal) or keeps serving
// (Nextcloud not answering yet, the normal first-start order). The waits are bounded because the
// regression is a binary that does NOT exit.
func TestID1NcReadCredentialAtBoot(t *testing.T) {
	bin := buildID1Binary(t, "")
	const derivationKeyHex = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	const refusedToken = "revoked-read-token"

	refusing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer refusing.Close()

	refusals := []struct {
		name         string
		token        string
		wantInOutput string
	}{
		{"empty_token", "", "NC_PROVISIONER_READ_APP_PASSWORD"},
		{"refused_token", refusedToken, "refused"},
	}
	if len(refusals) != 2 {
		t.Fatalf("expected two refusal cases, got %d", len(refusals))
	}
	for _, tc := range refusals {
		t.Run(tc.name+"_stops_the_process", func(t *testing.T) {
			port := freePort(t)
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, bin)
			cmd.Env = append(os.Environ(),
				"PORT="+port,
				"BIND_ADDR=127.0.0.1",
				"DBPATH="+t.TempDir(),
				"MTLS_ENABLED=false",
				"ENV=test",
				"NC_DERIVATION_KEY="+derivationKeyHex,
				"ID1_INTERNAL_SECRET=integration-secret",
				"NEXTCLOUD_URL="+refusing.URL,
				"NC_PROVISIONER_USER="+ncProvisionerTestUser,
				"NC_PROVISIONER_READ_APP_PASSWORD="+tc.token,
			)
			output, err := cmd.CombinedOutput()

			if ctx.Err() != nil {
				t.Fatalf("id1 kept running; it must refuse to boot.\n%s", output)
			}
			if err == nil {
				t.Fatalf("id1 exited cleanly; it must refuse to boot.\n%s", output)
			}
			if !strings.Contains(string(output), tc.wantInOutput) {
				t.Fatalf("the refusal must contain %q; got:\n%s", tc.wantInOutput, output)
			}
			if tc.token != "" && strings.Contains(string(output), tc.token) {
				t.Fatalf("the refusal must not echo the token; got:\n%s", output)
			}
			if resp, getErr := (&http.Client{Timeout: 2 * time.Second}).Get("http://127.0.0.1:" + port + "/health"); getErr == nil {
				resp.Body.Close()
				t.Fatal("id1 served /health despite a bad read credential")
			}
		})
	}

	t.Run("unreachable_nextcloud_keeps_serving", func(t *testing.T) {
		port := freePort(t)
		startID1(t, bin, map[string]string{
			"PORT":                             port,
			"DBPATH":                           t.TempDir(),
			"MTLS_ENABLED":                     "false",
			"ENV":                              "test",
			"NC_DERIVATION_KEY":                derivationKeyHex,
			"ID1_INTERNAL_SECRET":              "integration-secret",
			"NEXTCLOUD_URL":                    "http://127.0.0.1:" + freePort(t),
			"NC_PROVISIONER_USER":              ncProvisionerTestUser,
			"NC_PROVISIONER_READ_APP_PASSWORD": "integration-read-token",
		})
		client := &http.Client{Timeout: 5 * time.Second}
		base := "http://127.0.0.1:" + port
		assertJWKSHasRSAKey(t, client, base+"/pub/jwks.json")
		assertStatus(t, client, base+"/health", http.StatusOK)
		assertStatus(t, client, base+"/internal/nc-token?orcid=0000-0000-0000-0108", http.StatusUnauthorized)
	})
}

// TestID1NcProvisionerPasswordAtBoot pins what the built binary does with a wrong
// NC_PROVISIONER_PASSWORD: it keeps serving, presents the password to Nextcloud once at
// startup, and then answers every /internal/nc-provision request 500
// nextcloud_provisioner_password_refused without contacting Nextcloud. The startup check
// lives in main.go_, which `go test ./...` cannot compile, so this tier is the only one
// that can assert it.
func TestID1NcProvisionerPasswordAtBoot(t *testing.T) {
	bin := buildID1Binary(t, "")
	const derivationKeyHex = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	const readToken = "integration-read-token"
	const wrongPassword = "integration-wrong-login-password"

	var mu sync.Mutex
	loginPasswordRequests := 0
	nextcloud := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, password, _ := r.BasicAuth()
		w.Header().Set("Content-Type", "application/json")
		if password == readToken {
			_, _ = w.Write([]byte(`{"ocs":{"meta":{"statuscode":200,"status":"ok","message":"OK"},"data":{"id":"0000-0000-0000-0009"}}}`))
			return
		}
		mu.Lock()
		loginPasswordRequests++
		mu.Unlock()
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"ocs":{"meta":{"statuscode":997,"status":"failure","message":"Current user is not logged in"},"data":[]}}`))
	}))
	defer nextcloud.Close()
	countLoginPasswordRequests := func() int {
		mu.Lock()
		defer mu.Unlock()
		return loginPasswordRequests
	}

	port := freePort(t)
	startID1(t, bin, map[string]string{
		"PORT":                             port,
		"DBPATH":                           t.TempDir(),
		"MTLS_ENABLED":                     "false",
		"ENV":                              "test",
		"NC_DERIVATION_KEY":                derivationKeyHex,
		"ID1_INTERNAL_SECRET":              "integration-secret",
		"NEXTCLOUD_URL":                    nextcloud.URL,
		"NC_PROVISIONER_USER":              ncProvisionerTestUser,
		"NC_PROVISIONER_PASSWORD":          wrongPassword,
		"NC_PROVISIONER_READ_APP_PASSWORD": readToken,
	})
	client := &http.Client{Timeout: 5 * time.Second}
	base := "http://127.0.0.1:" + port
	assertJWKSHasRSAKey(t, client, base+"/pub/jwks.json")
	assertStatus(t, client, base+"/health", http.StatusOK)

	if got := countLoginPasswordRequests(); got != 1 {
		t.Fatalf("the startup check must present the login password once before serving; got %d requests", got)
	}
	for attempt := 1; attempt <= 3; attempt++ {
		req, err := http.NewRequest(http.MethodPost, base+"/internal/nc-provision?orcid=0000-0000-0000-0108", nil)
		if err != nil {
			t.Fatalf("attempt %d: build request: %v", attempt, err)
		}
		req.Header.Set("X-ID1-Internal-Secret", "integration-secret")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("attempt %d: %v", attempt, err)
		}
		var body bytes.Buffer
		_, _ = body.ReadFrom(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusInternalServerError {
			t.Fatalf("attempt %d: got %d, want 500; body %q", attempt, resp.StatusCode, body.String())
		}
		if !strings.Contains(body.String(), `"nextcloud_provisioner_password_refused"`) {
			t.Fatalf("attempt %d: body %q lacks the error code", attempt, body.String())
		}
		if strings.Contains(body.String(), wrongPassword) {
			t.Fatalf("attempt %d: the answer must not echo the password; got %q", attempt, body.String())
		}
	}
	if got := countLoginPasswordRequests(); got != 1 {
		t.Fatalf("no account-creation request may reach Nextcloud after the refusal; got %d login-password requests", got)
	}
}

// assertNcStatus issues a request with an explicit method and optional
// X-ID1-Internal-Secret header, asserting the status. The file's existing
// assertStatus only does GET without headers.
func assertNcStatus(t *testing.T, client *http.Client, method, url, secret string, want int) {
	t.Helper()
	req, err := http.NewRequest(method, url, nil)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	if secret != "" {
		req.Header.Set("X-ID1-Internal-Secret", secret)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != want {
		t.Fatalf("%s %s: got %d, want %d", method, url, resp.StatusCode, want)
	}
}

// TestID1RefusesToStartWithoutNamespace pins the owner's ruling that
// CURATORIUM_NAMESPACE is a core Curatorium value with no default: there is no
// useful id1 without it, so an unset value stops the process at boot rather
// than being discovered later.
//
// This tier is the only one that can assert it. The refusal lives in main(),
// which `go test ./...` cannot compile, and the whole point is that the server
// never reaches its listener - a unit test on the resolver alone proves the
// panic, not that the process actually declines to serve.
//
// Before the fix an unset namespace silently became the literal
// "curatorium-test", so the binary started normally and the misconfiguration
// only surfaced as a denied Secret write on a server whose namespace differed.
func TestID1RefusesToStartWithoutNamespace(t *testing.T) {
	bin := buildID1Binary(t, "")
	port := freePort(t)

	// Bounded, because the regression this guards against is precisely a binary
	// that DOESN'T exit: an unbounded wait would hang the suite instead of
	// failing it. Measured against a deliberately reverted main.go_, which
	// serves indefinitely.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, bin)
	cmd.Env = append(os.Environ(),
		"PORT="+port,
		"DBPATH="+t.TempDir(),
		"MTLS_ENABLED=false",
		"BIND_ADDR=127.0.0.1",
		"ENV=test",
		// Explicitly empty, overriding whatever .env.test put in the
		// environment. Later entries win in exec, so this is the unset case.
		"CURATORIUM_NAMESPACE=",
	)
	output, err := cmd.CombinedOutput()

	if ctx.Err() != nil {
		t.Fatalf("id1 kept running with no namespace; it must refuse to boot.\n%s", output)
	}
	if err == nil {
		t.Fatalf("id1 started and exited cleanly with no namespace; it must refuse to boot.\n%s", output)
	}
	if !strings.Contains(string(output), "CURATORIUM_NAMESPACE") {
		t.Fatalf("the refusal must name the variable an operator has to set; got:\n%s", output)
	}
	// It must die at boot, not after opening the port. A live listener here
	// would mean it served traffic with an unresolved namespace.
	if resp, err := (&http.Client{Timeout: 2 * time.Second}).Get("http://127.0.0.1:" + port + "/health"); err == nil {
		resp.Body.Close()
		t.Fatal("id1 served /health despite an unset namespace")
	}
}

// TestID1RefusesToStartWithoutBrowserOrigin pins the owner's ruling that
// CURATORIUM_BROWSER_ORIGIN has no default: an unset value stops the process at
// boot. The refusal lives in main(), which `go test ./...` cannot compile, so
// this tier is the only one that can assert the process declines to serve.
// The wait is bounded because the regression is a binary that does NOT exit.
func TestID1RefusesToStartWithoutBrowserOrigin(t *testing.T) {
	bin := buildID1Binary(t, "")
	port := freePort(t)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, bin)
	cmd.Env = append(os.Environ(),
		"PORT="+port,
		"DBPATH="+t.TempDir(),
		"MTLS_ENABLED=false",
		"BIND_ADDR=127.0.0.1",
		"ENV=test",
		// Explicitly empty, overriding the test default. Later entries win in
		// exec, so this is the unset case.
		"CURATORIUM_BROWSER_ORIGIN=",
	)
	output, err := cmd.CombinedOutput()

	if ctx.Err() != nil {
		t.Fatalf("id1 kept running with no browser origin; it must refuse to boot.\n%s", output)
	}
	if err == nil {
		t.Fatalf("id1 started and exited cleanly with no browser origin; it must refuse to boot.\n%s", output)
	}
	if !strings.Contains(string(output), "CURATORIUM_BROWSER_ORIGIN") {
		t.Fatalf("the refusal must name the variable an operator has to set; got:\n%s", output)
	}
	if resp, err := (&http.Client{Timeout: 2 * time.Second}).Get("http://127.0.0.1:" + port + "/health"); err == nil {
		resp.Body.Close()
		t.Fatal("id1 served /health despite an unset browser origin")
	}
}

// TestID1HostDaemonStartsWithoutNamespaceOrBrowserOrigin: the shared host
// annot8r_id1 runs in no cluster and serves no browser page, so a deployment that
// declares ID1_HOST_DAEMON=true starts and serves with neither CURATORIUM_NAMESPACE
// nor CURATORIUM_BROWSER_ORIGIN. Without the declaration the same environment still
// refuses (TestID1RefusesToStartWithoutNamespace and ...BrowserOrigin).
func TestID1HostDaemonStartsWithoutNamespaceOrBrowserOrigin(t *testing.T) {
	bin := buildID1Binary(t, "")
	port := freePort(t)
	startID1(t, bin, map[string]string{
		"PORT":                      port,
		"DBPATH":                    t.TempDir(),
		"MTLS_ENABLED":              "false",
		"ENV":                       "test",
		"ID1_HOST_DAEMON":           "true",
		"CURATORIUM_NAMESPACE":      "",
		"CURATORIUM_BROWSER_ORIGIN": "",
	})
	client := &http.Client{Timeout: 3 * time.Second}
	// Waits for the listener; a refused boot never serves a key set.
	assertJWKSHasRSAKey(t, client, "http://127.0.0.1:"+port+"/pub/jwks.json")
	assertStatus(t, client, "http://127.0.0.1:"+port+"/health", http.StatusOK)
}

// TestID1RefusesToStartWithoutBindAddr: id1 has no default bind address. With
// BIND_ADDR explicitly empty it must exit at boot, name the variable, and never open
// the port.
func TestID1RefusesToStartWithoutBindAddr(t *testing.T) {
	bin := buildID1Binary(t, "")
	port := freePort(t)

	// Bounded, because the regression this guards against is a binary that keeps
	// serving on every interface: an unbounded wait would hang the suite.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, bin)
	cmd.Env = append(os.Environ(),
		"PORT="+port,
		"DBPATH="+t.TempDir(),
		"MTLS_ENABLED=false",
		"ENV=test",
		// Explicitly empty, overriding whatever the surrounding environment holds.
		"BIND_ADDR=",
	)
	output, err := cmd.CombinedOutput()

	if ctx.Err() != nil {
		t.Fatalf("id1 kept running with no BIND_ADDR; it must refuse to boot.\n%s", output)
	}
	if err == nil {
		t.Fatalf("id1 started and exited cleanly with no BIND_ADDR; it must refuse to boot.\n%s", output)
	}
	if !strings.Contains(string(output), "BIND_ADDR") {
		t.Fatalf("the refusal must name the variable an operator has to set; got:\n%s", output)
	}
	if resp, err := (&http.Client{Timeout: 2 * time.Second}).Get("http://127.0.0.1:" + port + "/health"); err == nil {
		resp.Body.Close()
		t.Fatal("id1 served /health despite an unset BIND_ADDR")
	}
}

// TestID1ServesOnEveryAddressInBindAddr: a comma list opens one listener per entry on
// the shared port. 127.0.0.2 is a second loopback address on Linux, standing in for the
// pod address next to 127.0.0.1.
func TestID1ServesOnEveryAddressInBindAddr(t *testing.T) {
	bin := buildID1Binary(t, "")
	port := freePort(t)
	startID1(t, bin, map[string]string{
		"PORT":         port,
		"DBPATH":       t.TempDir(),
		"MTLS_ENABLED": "false",
		"ENV":          "test",
		"BIND_ADDR":    "127.0.0.1,127.0.0.2",
	})
	client := &http.Client{Timeout: 3 * time.Second}
	assertJWKSHasRSAKey(t, client, "http://127.0.0.1:"+port+"/pub/jwks.json")
	assertJWKSHasRSAKey(t, client, "http://127.0.0.2:"+port+"/pub/jwks.json")
}

// buildID1Binary compiles main.go_ into a runnable binary from the committed
// main-module/go.mod and go.sum, as apps/id1/Dockerfile does; the replace directive is
// pointed at this checkout's library because the binary is built in a temporary directory.
// goTags is passed to `go build -tags=...`; "" builds the production shape.
func buildID1Binary(t *testing.T, goTags string) string {
	t.Helper()
	idSrc, err := os.Getwd() // `go test` runs in the package dir = the id1 module root
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	mainSrc := filepath.Join(idSrc, "main.go_")
	if _, err := os.Stat(mainSrc); err != nil {
		t.Fatalf("main.go_ not found at %s: %v", mainSrc, err)
	}
	data, err := os.ReadFile(mainSrc)
	if err != nil {
		t.Fatalf("read main.go_: %v", err)
	}
	buildDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(buildDir, "main.go"), data, 0o644); err != nil {
		t.Fatalf("write main.go: %v", err)
	}
	binPath := filepath.Join(buildDir, "id1app")
	for _, name := range []string{"go.mod", "go.sum"} {
		committed, err := os.ReadFile(filepath.Join(idSrc, "main-module", name))
		if err != nil {
			t.Fatalf("read main-module/%s: %v", name, err)
		}
		if err := os.WriteFile(filepath.Join(buildDir, name), committed, 0o644); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	steps := [][]string{
		{"go", "mod", "edit", "-replace", "github.com/qodex/id1=" + idSrc},
		{"go", "build", "-mod=readonly", "-tags=" + goTags, "-o", binPath, "."},
	}
	for _, args := range steps {
		cmd := exec.Command(args[0], args[1:]...)
		cmd.Dir = buildDir
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build step %v failed: %v\n%s", args, err, out)
		}
	}
	return binPath
}

// startID1 launches the binary with the given env and registers cleanup that kills it.
func startID1(t *testing.T, bin string, env map[string]string) {
	t.Helper()
	cmd := exec.Command(bin)
	// BIND_ADDR has no default, so every launch names the loopback address the test
	// client dials. A caller that passes its own BIND_ADDR wins: later entries win in exec.
	cmd.Env = append(os.Environ(), "BIND_ADDR=127.0.0.1")
	for k, v := range env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start id1: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
}

// TestID1CapsRequestBodiesOnTheLiveBinary proves the built binary serves the
// LimitBody-wrapped mux: a body over the default cap is refused on an ordinary
// route, while the key/value route still takes it. `go test ./...` cannot
// compile main.go_, so this tier is the only one that can assert it. The sizes
// stay small (65 KiB) so the server reads the whole request and the client
// always sees the answer.
func TestID1CapsRequestBodiesOnTheLiveBinary(t *testing.T) {
	bin := buildID1Binary(t, "")
	port := freePort(t)
	startID1(t, bin, map[string]string{
		"PORT":         port,
		"DBPATH":       t.TempDir(),
		"MTLS_ENABLED": "false",
		"ENV":          "test",
	})
	client := &http.Client{Timeout: 10 * time.Second}
	base := "http://127.0.0.1:" + port
	assertJWKSHasRSAKey(t, client, base+"/pub/jwks.json")

	post := func(path string, size int64) int {
		resp, err := client.Post(base+path, "application/octet-stream", bytes.NewReader(make([]byte, size)))
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}

	if got := post("/auth/refresh", DefaultBodyLimitBytes+1); got != http.StatusRequestEntityTooLarge {
		t.Errorf("POST /auth/refresh with a body over the default cap = %d, want 413", got)
	}
	if got := post("/auth/refresh", 1024); got == http.StatusRequestEntityTooLarge {
		t.Error("POST /auth/refresh with a small body must not answer 413")
	}
	if got := post("/nobody/data", DefaultBodyLimitBytes+1); got == http.StatusRequestEntityTooLarge {
		t.Error("the key/value route must accept a body over the default cap, got 413")
	}
}

func freePort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen for free port: %v", err)
	}
	defer l.Close()
	_, port, err := net.SplitHostPort(l.Addr().String())
	if err != nil {
		t.Fatalf("split host port: %v", err)
	}
	return port
}

// assertJWKSHasRSAKey polls url until it returns 200 with a JWKS containing an RSA key,
// or fails after a startup grace window.
func assertJWKSHasRSAKey(t *testing.T, client *http.Client, url string) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	var lastErr error
	for time.Now().Before(deadline) {
		resp, err := client.Get(url)
		if err != nil {
			lastErr = err
			time.Sleep(250 * time.Millisecond)
			continue
		}
		var body struct {
			Keys []struct {
				Kty string `json:"kty"`
			} `json:"keys"`
		}
		dec := json.NewDecoder(resp.Body)
		derr := dec.Decode(&body)
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK && derr == nil && len(body.Keys) > 0 && body.Keys[0].Kty == "RSA" {
			return
		}
		lastErr = err
		time.Sleep(250 * time.Millisecond)
	}
	t.Fatalf("JWKS at %s never returned an RSA key: %v", url, lastErr)
}

const integrationTestMintSecret = "integration-test-mint-secret"

func assertStatusWithHeader(t *testing.T, client *http.Client, url, header, value string, want int) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatalf("build GET %s: %v", url, err)
	}
	req.Header.Set(header, value)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != want {
		t.Fatalf("GET %s with %s = %d, want %d", url, header, resp.StatusCode, want)
	}
}

func assertStatus(t *testing.T, client *http.Client, url string, want int) {
	t.Helper()
	resp, err := client.Get(url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != want {
		t.Fatalf("GET %s = %d, want %d", url, resp.StatusCode, want)
	}
}

func selfSignedCert(t *testing.T) (certFile, keyFile string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	dir := t.TempDir()
	certFile = filepath.Join(dir, "server.crt")
	keyFile = filepath.Join(dir, "server.key")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: mustMarshalPKCS8(t, key)})
	if err := os.WriteFile(certFile, certPEM, 0o644); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	return certFile, keyFile
}

func mustMarshalPKCS8(t *testing.T, key *rsa.PrivateKey) []byte {
	t.Helper()
	b, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	return b
}
