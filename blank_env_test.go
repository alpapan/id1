// apps/id1/blank_env_test.go
//
// group: config
// tags: environment, secrets, testing
// summary: Tests that a blank (empty or whitespace-only) setting counts as unset.
//
//

package id1

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// blankSetting is a whitespace-only value, as a rendered manifest or env file can deliver one.
const blankSetting = "  \t "

// requireCaseIDs fails when a table's case names differ from want in number or membership.
func requireCaseIDs(t *testing.T, got []string, want ...string) {
	t.Helper()
	require.Len(t, got, len(want))
	require.ElementsMatch(t, want, got)
}

func TestRequiredSettingHaltsWhenBlank(t *testing.T) {
	cases := []struct {
		env  string
		read func()
	}{
		{"ID1_JWT_ISSUER", func() { jwtIssuer() }},
		{"CURATORIUM_NAMESPACE", func() { curatoriumNamespace() }},
		{"CURATORIUM_BROWSER_ORIGIN", func() { browserOrigin() }},
	}
	var names []string
	for _, tc := range cases {
		names = append(names, tc.env)
	}
	requireCaseIDs(t, names, "ID1_JWT_ISSUER", "CURATORIUM_NAMESPACE", "CURATORIUM_BROWSER_ORIGIN")
	for _, tc := range cases {
		t.Run(tc.env, func(t *testing.T) {
			t.Setenv("ID1_HOST_DAEMON", "")
			t.Setenv(tc.env, blankSetting)
			defer func() {
				r := recover()
				require.NotNil(t, r, "a blank %s must halt", tc.env)
				assert.Contains(t, fmt.Sprint(r), tc.env)
			}()
			tc.read()
		})
	}
}

func TestBlankSharedSecretIsNeverLive(t *testing.T) {
	cases := []struct {
		name     string
		accepted func(t *testing.T) bool
	}{
		{"secretMatches", func(*testing.T) bool { return secretMatches(blankSetting, blankSetting) }},
		{"validInternalSecret", func(t *testing.T) bool {
			t.Setenv("ID1_INTERNAL_SECRET", blankSetting)
			return validInternalSecret(blankSetting)
		}},
		{"NcEndpointsEnabled", func(*testing.T) bool {
			return NcEndpointsEnabled(strings.Repeat("ab", NcDerivationKeyBytes), blankSetting)
		}},
	}
	var names []string
	for _, tc := range cases {
		names = append(names, tc.name)
	}
	requireCaseIDs(t, names, "secretMatches", "validInternalSecret", "NcEndpointsEnabled")
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.False(t, tc.accepted(t))
		})
	}
}

func TestBlankAudienceTakesTheDefault(t *testing.T) {
	t.Setenv("ID1_JWT_AUDIENCE", blankSetting)
	assert.Equal(t, defaultJWTAudience, jwtAudience())
}

// storedSigningKey generates a signing key into a fresh store and empties the
// in-memory cache, so the next read starts from the store.
func storedSigningKey(t *testing.T) (kv KeyValueStore, keyID string, privPEM string) {
	t.Helper()
	stubSecretWriter(t, nil)
	t.Setenv("ID1_JWT_PRIVATE_KEY", "")
	kv = setupTestKVStore(t)
	keyID, _, err := GetOrCreateSigningKey(kv)
	require.NoError(t, err)
	stored, err := kv.CmdGet(privKeyPath)
	require.NoError(t, err)
	_memKeyMu.Lock()
	_memKeyID, _memPrivKey = "", nil
	_memKeyMu.Unlock()
	return kv, keyID, string(stored)
}

func publishedKeyIDs(t *testing.T, kv KeyValueStore) []string {
	t.Helper()
	raw, err := getJWKS(kv)
	require.NoError(t, err)
	var set JWKS
	require.NoError(t, json.Unmarshal(raw, &set))
	ids := []string{}
	for _, key := range set.Keys {
		ids = append(ids, key.Kid)
	}
	return ids
}

func TestBlankSigningKeySettingFallsBackToTheStoredKey(t *testing.T) {
	kv, keyID, _ := storedSigningKey(t)
	t.Setenv("ID1_JWT_PRIVATE_KEY", blankSetting)
	t.Setenv("ID1_JWT_KEY_ID", blankSetting)

	assert.Equal(t, []string{keyID}, publishedKeyIDs(t, kv))
	got, _, err := GetOrCreateSigningKey(kv)
	require.NoError(t, err)
	assert.Equal(t, keyID, got)
}

func TestBlankSigningKeyIDCountsAsUnset(t *testing.T) {
	kv, _, privPEM := storedSigningKey(t)
	t.Setenv("ID1_JWT_PRIVATE_KEY", privPEM)
	t.Setenv("ID1_JWT_KEY_ID", blankSetting)

	assert.Empty(t, publishedKeyIDs(t, kv), "a key with no identifier is never published")
	_, _, err := GetOrCreateSigningKey(kv)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "ID1_JWT_KEY_ID")
}

// A private key the environment supplies is the only key id1 will sign with, so
// one it cannot use stops the start instead of leaving a server that signs nothing.
func TestAnUnusableSuppliedSigningKeyStopsTheStart(t *testing.T) {
	kv, _, privPEM := storedSigningKey(t)
	cases := []struct {
		name, privateKey, keyID, named string
		fatal                          bool
	}{
		{"blank key id", privPEM, blankSetting, "ID1_JWT_KEY_ID", true},
		{"unparsable key", "not a PEM key", "kid-1", "ID1_JWT_PRIVATE_KEY", true},
		{"usable pair", privPEM, "kid-1", "initialized", false},
	}
	var names []string
	for _, tc := range cases {
		names = append(names, tc.name)
	}
	requireCaseIDs(t, names, "blank key id", "unparsable key", "usable pair")
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("ID1_JWT_PRIVATE_KEY", tc.privateKey)
			t.Setenv("ID1_JWT_KEY_ID", tc.keyID)

			fatal, message := InitSigningKeyAtBoot(kv)

			assert.Equal(t, tc.fatal, fatal, message)
			assert.Contains(t, message, tc.named)
			assert.NotContains(t, message, "PRIVATE KEY-----")
		})
	}
}

func TestBlankPreviousDerivationKeyIsSilent(t *testing.T) {
	key, logLine := NcPreviousKeyForFallback(blankSetting, make([]byte, NcDerivationKeyBytes))
	assert.Nil(t, key)
	assert.Empty(t, logLine)
}

func TestNewNextcloudClientReadsBlankSettingsAsUnset(t *testing.T) {
	for _, name := range []string{"NEXTCLOUD_URL", "NC_PROVISIONER_USER", "NC_PROVISIONER_PASSWORD", "NC_PROVISIONER_READ_APP_PASSWORD"} {
		t.Setenv(name, blankSetting)
	}
	c := NewNextcloudClient()
	assert.Equal(t, []string{"", "", "", ""}, []string{c.URL, c.Username, c.Password, c.ReadPassword})
}

func TestVerifyNcReadCredentialAtBootHaltsWithoutNextcloudURL(t *testing.T) {
	t.Setenv("NEXTCLOUD_URL", blankSetting)
	t.Setenv("NC_PROVISIONER_USER", readCredTestAdmin)
	t.Setenv("NC_PROVISIONER_PASSWORD", readCredTestPassword)
	t.Setenv("NC_PROVISIONER_READ_APP_PASSWORD", readCredTestToken)

	fatal, message := VerifyNcReadCredentialAtBoot(NewNextcloudClient())

	assert.True(t, fatal)
	assert.Contains(t, message, "NEXTCLOUD_URL")
	assert.NotContains(t, message, readCredTestToken)
	assert.NotContains(t, message, readCredTestPassword)
}

func TestNextcloudProxyConfigRefusesBlankAsItRefusesUnset(t *testing.T) {
	edgeSecret := map[string]string{"EDGE_PROOF_METHOD": "edge-secret"}
	mtls := map[string]string{"MTLS_ENABLED": "true"}
	cases := []struct {
		key  string
		with map[string]string
	}{
		{"NEXTCLOUD_PROXY_URL", nil},
		{"EDGE_PROOF_METHOD", nil},
		{"POD_EGRESS_CLUSTER_POD_CIDR", nil},
		{"EDGE_PROOF_SECRET", edgeSecret},
		{"TRAEFIK_PROXY_CA_FILE", mtls},
		{"NEXTCLOUD_CLIENT_CERT_FILE", nil},
		{"NEXTCLOUD_CLIENT_KEY_FILE", nil},
		{"NEXTCLOUD_SERVER_CA_FILE", nil},
	}
	var names []string
	for _, tc := range cases {
		names = append(names, tc.key)
	}
	requireCaseIDs(t, names, "NEXTCLOUD_PROXY_URL", "EDGE_PROOF_METHOD", "POD_EGRESS_CLUSTER_POD_CIDR",
		"EDGE_PROOF_SECRET", "TRAEFIK_PROXY_CA_FILE", "NEXTCLOUD_CLIENT_CERT_FILE",
		"NEXTCLOUD_CLIENT_KEY_FILE", "NEXTCLOUD_SERVER_CA_FILE")
	files := writeProxyEnvFiles(t)
	for _, tc := range cases {
		t.Run(tc.key, func(t *testing.T) {
			resolve := func(value string) error {
				overrides := map[string]string{tc.key: value}
				for k, v := range tc.with {
					overrides[k] = v
				}
				_, err := ResolveNextcloudProxyConfig(proxyEnv(files, overrides))
				return err
			}
			unset, blank := resolve(""), resolve(blankSetting)
			require.Error(t, unset)
			require.Error(t, blank, "a blank %s must be refused", tc.key)
			assert.Equal(t, unset.Error(), blank.Error())
		})
	}
}

// setOrcidEnv declares a complete ORCID configuration.
func setOrcidEnv(t *testing.T) {
	t.Helper()
	t.Setenv("ORCID_ISSUER_URL", "https://orcid.example")
	t.Setenv("ORCID_CLIENT_ID", "client-id")
	t.Setenv("ORCID_CLIENT_SECRET", "client-secret")
	t.Setenv("ORCID_REDIRECT_URL", "https://curatorium.example/auth/orcid/callback")
	t.Setenv("FRONTEND_URL", "https://curatorium.example/auth/register")
}

func TestNewOrcidHandlerRefusesABlankRequiredSetting(t *testing.T) {
	names := []string{"ORCID_ISSUER_URL", "ORCID_CLIENT_ID", "ORCID_CLIENT_SECRET", "ORCID_REDIRECT_URL", "FRONTEND_URL"}
	requireCaseIDs(t, names, "ORCID_ISSUER_URL", "ORCID_CLIENT_ID", "ORCID_CLIENT_SECRET", "ORCID_REDIRECT_URL", "FRONTEND_URL")
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			setOrcidEnv(t)
			t.Setenv(name, blankSetting)
			_, err := NewOrcidHandler(setupTestKVStore(t))
			require.Error(t, err)
			assert.Contains(t, err.Error(), name)
		})
	}
}

// A FRONTEND_URL without an http(s) scheme and a host names no origin, so the
// redirect_uri comparison against it would admit targets it does not name.
func TestNewOrcidHandlerRefusesAFrontendURLThatNamesNoOrigin(t *testing.T) {
	values := []string{"localhost:19001", "/auth/register", "//curatorium.example/auth/register", "https:///auth/register", "ftp://curatorium.example/", "https://curatorium.example/%zz"}
	for _, value := range values {
		t.Run(value, func(t *testing.T) {
			setOrcidEnv(t)
			t.Setenv("FRONTEND_URL", value)
			_, err := NewOrcidHandler(setupTestKVStore(t))
			require.Error(t, err)
			assert.Contains(t, err.Error(), "FRONTEND_URL")
		})
	}
}

// Without both client credentials ORCID sign-in is off and the URL settings are
// not read; with both, a missing URL setting is an error the caller halts on.
func TestConfiguredOrcidHandler(t *testing.T) {
	for _, name := range []string{"ORCID_CLIENT_ID", "ORCID_CLIENT_SECRET"} {
		t.Run("off without "+name, func(t *testing.T) {
			setOrcidEnv(t)
			t.Setenv(name, blankSetting)
			t.Setenv("FRONTEND_URL", "")
			h, err := ConfiguredOrcidHandler(setupTestKVStore(t))
			require.NoError(t, err)
			assert.Nil(t, h)
		})
	}
	for _, name := range []string{"ORCID_ISSUER_URL", "ORCID_REDIRECT_URL", "FRONTEND_URL"} {
		t.Run("refused without "+name, func(t *testing.T) {
			setOrcidEnv(t)
			t.Setenv(name, blankSetting)
			h, err := ConfiguredOrcidHandler(setupTestKVStore(t))
			require.Error(t, err)
			assert.Contains(t, err.Error(), name)
			assert.Nil(t, h)
		})
	}
	t.Run("on with a complete configuration", func(t *testing.T) {
		setOrcidEnv(t)
		h, err := ConfiguredOrcidHandler(setupTestKVStore(t))
		require.NoError(t, err)
		assert.NotNil(t, h)
	})
}

// setMTLSEnv turns mTLS on with a usable server certificate and CA, and none of
// the optional certificate settings.
func setMTLSEnv(t *testing.T) {
	t.Helper()
	certFile, keyFile, caFile := generateTestCerts(t)
	t.Setenv("MTLS_ENABLED", "true")
	t.Setenv("SSL_CERTFILE", certFile)
	t.Setenv("SSL_KEYFILE", keyFile)
	t.Setenv("SSL_CA_CERTS", caFile)
	for _, name := range []string{"TRAEFIK_PROXY_CA_FILE", "SSL_LE_CERTFILE", "SSL_LE_KEYFILE"} {
		t.Setenv(name, "")
	}
}

func TestBuildTLSConfigReadsABlankTraefikCASettingAsUnset(t *testing.T) {
	setMTLSEnv(t)
	t.Setenv("TRAEFIK_PROXY_CA_FILE", blankSetting)
	_, err := BuildTLSConfig()
	require.NoError(t, err)
}

// With mTLS on, an outbound transport without the dedicated CA would verify
// servers against the system root pool, so a blank SSL_CA_CERTS is refused.
func TestBuildTLSRefusesABlankCASetting(t *testing.T) {
	builders := map[string]func() error{
		"server":    func() error { _, err := BuildTLSConfig(); return err },
		"transport": func() error { _, err := BuildTLSTransport(); return err },
	}
	for name, build := range builders {
		for _, value := range []string{"", blankSetting} {
			t.Run(name+" "+strconv.Quote(value), func(t *testing.T) {
				setMTLSEnv(t)
				t.Setenv("SSL_CA_CERTS", value)
				err := build()
				require.Error(t, err)
				assert.Contains(t, err.Error(), "SSL_CA_CERTS")
			})
		}
	}
}

// A client whose mTLS transport cannot be built sends nothing: falling back to
// the default transport would carry the provisioning credential to a server
// verified against the system root pool.
func TestNextcloudClientSendsNothingWithoutAUsableTLSTransport(t *testing.T) {
	setMTLSEnv(t)
	t.Setenv("SSL_CA_CERTS", "")
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests++ }))
	defer server.Close()
	client := &NextcloudClient{URL: server.URL, Username: "provisioner", ReadPassword: "token"}

	err := client.CheckProvisionerReadCredential(context.Background())

	require.Error(t, err)
	assert.Contains(t, err.Error(), "SSL_CA_CERTS")
	assert.Zero(t, requests)
}

func TestEnvFileFillsABlankVariableInTheTestHarness(t *testing.T) {
	const name = "ID1_BLANK_ENV_PROBE"
	t.Setenv(name, blankSetting)
	path := filepath.Join(t.TempDir(), ".env.test")
	require.NoError(t, os.WriteFile(path, []byte(name+"=from-file\n"), 0o600))

	parseEnvFile(path)

	assert.Equal(t, "from-file", os.Getenv(name))
}
