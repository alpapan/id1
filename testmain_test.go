// apps/id1/testmain_test.go
//
// group: utils
// tags: testing, setup, fixtures
// summary: Test setup and shared fixtures for integration tests.
// Provides test utilities and common initialization logic.
//
//

package id1

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestMain loads .env.test from the monorepo root before running tests.
// Go's test runner does not load .env files automatically, so tests that
// read environment variables (e.g. HTTP_FRONTEND_PORT) need this bootstrap.
func TestMain(m *testing.M) {
	loadEnvTest()
	loadTestOnlyDefaults()
	os.Exit(m.Run())
}

// loadTestOnlyDefaults sets environment variables that production code
// requires with no fallback (see jwtIssuer in jwt_signing.go, browserOrigin in resp.go and
// NewOrcidHandler in orcid.go) but that
// .env.test does not carry, so unit tests that mint a JWT without caring
// about the issuer value do not depend on ambient shell state. Individual
// tests that exercise the unset/panic behavior itself (e.g.
// TestJwtIssuerPanicsWhenUnset) override this via t.Setenv, which restores
// this default afterward. Safe as a process-global os.Setenv (rather than
// a per-test t.Setenv) because TestMain runs exactly once per test binary
// invocation and completes before any test function starts, so the
// sentinel is always in place before the first t.Setenv override runs.
func loadTestOnlyDefaults() {
	if EnvUnlessBlank("ID1_JWT_ISSUER") == "" {
		os.Setenv("ID1_JWT_ISSUER", "http://id1-router:8080")
	}
	if EnvUnlessBlank("CURATORIUM_BROWSER_ORIGIN") == "" {
		os.Setenv("CURATORIUM_BROWSER_ORIGIN", "https://curatorium.example")
	}
	// No certificate files exist for the unit run, so mTLS is off whatever
	// .env.test declares; a test of the TLS branch turns it on with t.Setenv.
	os.Setenv("MTLS_ENABLED", "false")
	// A binary started with the ORCID client credentials .env.test carries halts
	// without these two.
	if EnvUnlessBlank("ORCID_REDIRECT_URL") == "" {
		os.Setenv("ORCID_REDIRECT_URL", "http://localhost/auth/orcid/callback")
	}
	if EnvUnlessBlank("FRONTEND_URL") == "" {
		os.Setenv("FRONTEND_URL", "http://localhost/auth/register")
	}
}

// loadEnvTest walks up from the current directory to find .env.test and
// sets any variables that are absent or blank in the environment. This means
// explicit env overrides (e.g. ENV=test go test) still take precedence.
func loadEnvTest() {
	dir, err := os.Getwd()
	if err != nil {
		return
	}
	for {
		path := filepath.Join(dir, ".env.test")
		if _, err := os.Stat(path); err == nil {
			parseEnvFile(path)
			return
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return // reached filesystem root
		}
		dir = parent
	}
}

// parseEnvFile reads a .env file and sets variables that are absent or blank
// in the environment. Handles KEY=VALUE, quoted values, comments, and blank
// lines.
func parseEnvFile(path string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		// Strip surrounding quotes
		if len(value) >= 2 && ((value[0] == '"' && value[len(value)-1] == '"') ||
			(value[0] == '\'' && value[len(value)-1] == '\'')) {
			value = value[1 : len(value)-1]
		}
		// An explicit env override takes precedence; a blank one is no override.
		ApplyDotEnv(map[string]string{key: value})
	}
}
