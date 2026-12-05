// apps/id1/jwt_signing.go
//
// group: jwt
// tags: jwt, signing, rs256, jwks
// summary: RS256 JWT signing and JWKS generation for authentication.
// Provides JWT signing with RSA keys, JWKS endpoint for public key distribution,
// and token validation for Curatorium backend.
//
//

package id1

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// bootID is the per-process identifier minted at package init and embedded
// as the id1_boot_id claim in every JWT issued by signJWT(). It lets
// curatorium-backend distinguish "same id1 pod continuing" (kid unchanged,
// bootID unchanged) from "id1 pod restarted with persisted key" (kid
// unchanged but bootID differs). The Apollo user-provisioning bridge uses
// this signal to re-sync the user's role on every pod restart without
// forcing a JWT signing-key rotation.
//
// 16 random bytes -> 32 lowercase hex chars. Initialisation failure falls
// back to a deterministic empty placeholder rather than panicking; callers
// treat "" as "no restart signal available" and err on the side of
// re-syncing, so an init-time fallback is safe.
var bootID = func() string {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return ""
	}
	return hex.EncodeToString(buf)
}()

// BootID returns the process-level id1 boot identifier. Exported for tests
// and for any internal caller that wants to compare against a JWT's
// id1_boot_id claim without decoding a token.
func BootID() string { return bootID }

// KeyValueStore defines the interface for key-value storage operations.
// It mirrors id1's existing CmdGet and CmdSet function signatures.
type KeyValueStore interface {
	CmdGet(key string) ([]byte, error)
	CmdSet(key string, value []byte) error
}

// ID1KeyValueStore implements KeyValueStore using id1's actual KV operations.
type ID1KeyValueStore struct{}

func (ID1KeyValueStore) CmdGet(key string) ([]byte, error) {
	k, err := K(key)
	if err != nil {
		return nil, fmt.Errorf("invalid key %q: %w", key, err)
	}
	return CmdGet(k).execUnauthorised()
}

func (ID1KeyValueStore) CmdSet(key string, value []byte) error {
	k, err := K(key)
	if err != nil {
		return fmt.Errorf("invalid key %q: %w", key, err)
	}
	_, err = CmdSet(k, map[string]string{}, value).execUnauthorised()
	return err
}

// HandleJWKS returns an HTTP handler that serves the JWKS endpoint.
func HandleJWKS(kvStore KeyValueStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		jwksBytes, err := getJWKS(kvStore)
		if err != nil {
			http.Error(w, "Failed to get JWKS", http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		w.Write(jwksBytes)
	}
}

// IsDevOrTestEnv reports whether env is a non-production environment where
// test-helper endpoints such as /auth/test_user may be safely registered.
// Only the exact strings "test" and "dev" are permitted; comparison is case-sensitive.
func IsDevOrTestEnv(env string) bool {
	return env == "test" || env == "dev"
}

// KVPaths for JWT signing keys
const (
	privKeyPath        = "_system/priv/jwt-signing-key"
	pubKeyPath         = "_system/pub/jwt-signing-key"
	privKeyPrevPath    = "_system/priv/jwt-signing-key-prev"
	pubKeyPrevPath     = "_system/pub/jwt-signing-key-prev"
	defaultJWTAudience = "curatorium-backend"
	jwtExpirationHours = 1
)

// previousKeyOverlap is how long after a rotation the previous signing key stays
// trusted: one token lifetime, so a token signed before the rotation can reach
// its own expiry.
const previousKeyOverlap = jwtExpirationHours * time.Hour

// rotatedAtHeader is the PEM header on the entry at pubKeyPrevPath that records,
// in RFC 3339, when that key was rotated out. It is part of the same entry as the
// key, so one write stores both.
const rotatedAtHeader = "Rotated-At"

// jwtAudience returns the JWT audience claim, overridable via ID1_JWT_AUDIENCE.
// An unset or blank value falls back to the curatorium default, so curatorium is
// byte-for-byte unaffected. A dedicated instance (e.g. annot8r_id1) sets this to
// stamp its own audience instead of curatorium-backend.
func jwtAudience() string {
	if v := EnvUnlessBlank("ID1_JWT_AUDIENCE"); v != "" {
		return v
	}
	return defaultJWTAudience
}

// jwtIssuer returns the JWT issuer claim, set via ID1_JWT_ISSUER. There is no
// default: an unset or blank value panics, since this claim identifies the
// instance that minted the token and must match the backend's expectation exactly.
// This panic is process-level fail-fast, not per-request: main's startup
// path resolves the issuer before the HTTP server starts listening, so a
// missing ID1_JWT_ISSUER stops the process at boot rather than surfacing as
// a 500 on the first request that needs to sign a token.
func jwtIssuer() string {
	v := EnvUnlessBlank("ID1_JWT_ISSUER")
	if v == "" {
		panic("ID1_JWT_ISSUER is required and has no default; set it to the issuer URL this instance mints JWTs with")
	}
	return v
}

// JWTIssuer and JWTAudience expose the resolved issuer/audience claims so main can log
// them at startup. A dedicated instance (annot8r_id1) whose ID1_JWT_ISSUER/AUDIENCE is
// misconfigured otherwise silently stamps curatorium's defaults - a wrong audience is
// not rejected here, only downstream, where a bad token degrades to the public tier
// with no error. Logging the resolved values makes that misconfiguration visible.
func JWTIssuer() string   { return jwtIssuer() }
func JWTAudience() string { return jwtAudience() }

// _memKey caches the generated signing key in memory when KV storage is unavailable
// (no emptyDir under Shape B). All requests within a pod's lifetime use the same key;
// the next restart picks up the key from ID1_JWT_PRIVATE_KEY (patched into K8s Secret).
var (
	_memKeyMu   sync.Mutex
	_memKeyID   string
	_memPrivKey *rsa.PrivateKey
)

// InitSigningKeyAtBoot resolves the signing key before the server listens. It
// returns whether the process must stop and the line to log. A supplied
// ID1_JWT_PRIVATE_KEY is the only key GetOrCreateSigningKey will use, so one it
// cannot use (no ID1_JWT_KEY_ID, or not a private key) stops the process. A
// failure with no supplied key is logged and the process carries on.
func InitSigningKeyAtBoot(kvStore KeyValueStore) (fatal bool, message string) {
	if _, _, err := GetOrCreateSigningKey(kvStore); err != nil {
		supplied := EnvUnlessBlank("ID1_JWT_PRIVATE_KEY") != ""
		return supplied, fmt.Sprintf("Failed to initialize JWT signing key: %v", err)
	}
	return false, "JWT signing key initialized"
}

// GetOrCreateSigningKey returns the id1 JWT signing key, preferring the env
// var populated from the curatorium-secrets Secret, then falling back to the
// KV store (legacy transitional path), then generating + persisting if absent
// everywhere. Returns (keyID, privateKey, error). Key ID is SHA-256 JWK
// Thumbprint (RFC 7638).
//
// Priority order:
//  1. ID1_JWT_PRIVATE_KEY env var (PEM) + ID1_JWT_KEY_ID env var - new primary
//  2. KV store (_system/priv/jwt-signing-key) - legacy fallback
//  3. Generate new key, store in both KV + patch curatorium-secrets
func GetOrCreateSigningKey(kvStore KeyValueStore) (string, *rsa.PrivateKey, error) {
	// 1. Prefer env vars populated from curatorium-secrets.
	// This makes JWT keys survive an id1 pod restart without needing the KV
	// store on persistent storage - the K8s Secret is the durable ground truth.
	if envPEM := EnvUnlessBlank("ID1_JWT_PRIVATE_KEY"); envPEM != "" {
		keyID := EnvUnlessBlank("ID1_JWT_KEY_ID")
		if keyID == "" {
			return "", nil, fmt.Errorf("ID1_JWT_PRIVATE_KEY set but ID1_JWT_KEY_ID empty")
		}
		privKey, err := parsePrivateKey([]byte(envPEM))
		if err != nil {
			return "", nil, fmt.Errorf("parse ID1_JWT_PRIVATE_KEY: %w", err)
		}
		return keyID, privKey, nil
	}

	// 1.5. In-memory cache - populated by path 3 when KV is unavailable (no emptyDir).
	// Ensures the same key is used for all requests within this pod's lifetime.
	_memKeyMu.Lock()
	if _memPrivKey != nil {
		id, key := _memKeyID, _memPrivKey
		_memKeyMu.Unlock()
		return id, key, nil
	}
	_memKeyMu.Unlock()

	// 2. Fallback: KV store (legacy path for installs predating env-var primacy).
	privPEM, err := kvStore.CmdGet(privKeyPath)
	if err == nil && len(privPEM) > 0 {
		privKey, err := parsePrivateKey(privPEM)
		if err == nil {
			keyID := computeKeyID(&privKey.PublicKey)
			// Reaching here proves curatorium-secrets does not carry the key:
			// path 1 reads it from that Secret and did not fire. Retry the
			// write. Without this the Secret write happened only on the
			// freshly-generated path, so a single missed write became permanent
			// and silent - every later boot found the key in the KV, returned
			// here, and never tried again.
			_memKeyMu.Lock()
			_memKeyID = keyID
			_memPrivKey = privKey
			_memKeyMu.Unlock()
			// Cached above first, so the retry runs once per process rather
			// than on every request that resolves the key.
			persistKeyToKubeSecret(privPEM, keyID)
			return keyID, privKey, nil
		}
		// If parsing fails, generate new key below.
	}

	// Generate new RSA-2048 key pair
	privateKey, err := rsa.GenerateKey(cryptoRandReader, 2048)
	if err != nil {
		return "", nil, fmt.Errorf("failed to generate RSA key: %w", err)
	}

	// Encode private key to PEM
	privPEM = pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(privateKey),
	})

	// Encode public key to PEM
	pubBytes, err := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
	if err != nil {
		return "", nil, fmt.Errorf("failed to marshal public key: %w", err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PUBLIC KEY",
		Bytes: pubBytes,
	})

	// Store keys in KV (non-fatal: KV may be unavailable under Shape B with no emptyDir).
	if err := kvStore.CmdSet(privKeyPath, privPEM); err != nil {
		fmt.Printf("warning: failed to store private key in KV (no emptyDir?): %v\n", err)
	}
	if err := kvStore.CmdSet(pubKeyPath, pubPEM); err != nil {
		fmt.Printf("warning: failed to store public key in KV (no emptyDir?): %v\n", err)
	}

	keyID := computeKeyID(&privateKey.PublicKey)

	// Cache in memory so all requests within this pod's lifetime sign with the same key.
	_memKeyMu.Lock()
	_memKeyID = keyID
	_memPrivKey = privateKey
	_memKeyMu.Unlock()

	persistKeyToKubeSecret(privPEM, keyID)

	return keyID, privateKey, nil
}

// persistKeyToKubeSecret writes the key to curatorium-secrets and reports a
// failure without ending the process.
//
// The failure is not fatal because the key is already in the KV store, which is
// a PersistentVolumeClaim, so path 2 of GetOrCreateSigningKey recovers it after
// a restart. What a failure costs is the Secret-backed copy: the key then
// survives only as long as that volume does, and anything reading
// ID1_JWT_PRIVATE_KEY out of curatorium-secrets finds nothing. The message says
// exactly that, because a warning claiming the key is lost sends an operator
// hunting a failure that has not happened.
//
// An unset or blank CURATORIUM_NAMESPACE never reaches here: CuratoriumNamespace
// panics, and main resolves it at boot before the server starts listening.
func persistKeyToKubeSecret(privPEM []byte, keyID string) {
	// The host daemon holds no Kubernetes Secret and has no namespace to name.
	if HostDaemon() {
		return
	}
	if err := secretWriter(privPEM, keyID); err != nil {
		fmt.Printf(
			"warning: the signing key was not written to curatorium-secrets: %v. "+
				"It remains in the KV store, so a restart recovers it from there, but the "+
				"Secret-backed copy is missing and nothing can read the key out of "+
				"curatorium-secrets until this is fixed.\n", err)
	}
}

// secretWriter is the Secret write, indirected so a test can observe that it was
// attempted without reaching the Kubernetes API. Nothing in production
// reassigns it.
var secretWriter = storeKeyToKubeSecret

// serviceAccountTokenPath is the projected ServiceAccount token the kubelet
// mounts into every pod. Its presence is what distinguishes an in-cluster
// process from an out-of-cluster one. A variable rather than a constant so a
// test can present either shape; nothing in production reassigns it.
var serviceAccountTokenPath = "/var/run/secrets/kubernetes.io/serviceaccount/token"

// curatoriumNamespace returns the namespace this instance operates in, set via
// CURATORIUM_NAMESPACE. There is no default: an unset or blank value panics,
// exactly as jwtIssuer does for ID1_JWT_ISSUER, because the namespace is a core
// Curatorium value rather than an optional one and there is no useful id1 without
// it.
//
// Guessing is the specific thing this prevents. The Role authorising the
// signing-key PATCH is namespaced, so a guessed namespace addresses the write
// where this pod holds no permission and the request is denied; a guess also
// makes every misconfigured server report the same name, so the log cannot say
// which one is wrong.
//
// Process-level fail-fast, not per-request: main resolves this at boot, before
// the HTTP server starts listening, so a missing CURATORIUM_NAMESPACE stops the
// process there rather than surfacing later. The deployment supplies it from
// the pod's own metadata.namespace via the downward API, which is the namespace
// the Role lives in by construction.
func curatoriumNamespace() string {
	v := EnvUnlessBlank("CURATORIUM_NAMESPACE")
	if v == "" {
		panic("CURATORIUM_NAMESPACE is required and has no default; set it to the namespace this instance operates in")
	}
	return v
}

// CuratoriumNamespace exposes the resolved namespace so main can resolve it at
// boot, which is what turns an unset value into a refusal to start rather than
// a failure discovered later.
func CuratoriumNamespace() string { return curatoriumNamespace() }

// storeKeyToKubeSecret stores the private key and key ID to Kubernetes Secret
// using the in-cluster service account credentials. No kubectl binary required.
// The id1 ServiceAccount must have RBAC permission to patch curatorium-secrets.
//
// The token file is read BEFORE the namespace is resolved, and the order is
// load-bearing: out of cluster there is no token and no namespace, and the
// caller should hear about the absent cluster, which is expected, rather than
// about a namespace it had no reason to hold. Reaching the namespace check at
// all therefore means the process IS in a cluster, which is what makes an unset
// namespace a misconfiguration rather than a normal local run.
func storeKeyToKubeSecret(privPEM []byte, keyID string) error {
	// Read in-cluster service account token (auto-mounted by Kubernetes)
	tokenBytes, err := os.ReadFile(serviceAccountTokenPath)
	if err != nil {
		return fmt.Errorf("not running in a Kubernetes cluster (no service account token): %w", err)
	}

	namespace := curatoriumNamespace()

	// Read the cluster CA certificate to verify the API server
	caCertBytes, err := os.ReadFile("/var/run/secrets/kubernetes.io/serviceaccount/ca.crt")
	if err != nil {
		return fmt.Errorf("failed to read cluster CA cert: %w", err)
	}
	caCertPool := x509.NewCertPool()
	if !caCertPool.AppendCertsFromPEM(caCertBytes) {
		return fmt.Errorf("failed to parse cluster CA cert")
	}

	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: caCertPool},
		},
		Timeout: 10 * time.Second,
	}

	apiHost, apiPort := kubeAPIAddress()

	privKeyB64 := base64.StdEncoding.EncodeToString(privPEM)
	keyIDB64 := base64.StdEncoding.EncodeToString([]byte(keyID))
	patch := fmt.Sprintf(`{"data":{"ID1_JWT_PRIVATE_KEY":"%s","ID1_JWT_KEY_ID":"%s"}}`,
		privKeyB64, keyIDB64)

	apiURL := fmt.Sprintf("https://%s:%s/api/v1/namespaces/%s/secrets/curatorium-secrets",
		apiHost, apiPort, namespace)

	req, err := http.NewRequest(http.MethodPatch, apiURL, strings.NewReader(patch))
	if err != nil {
		return fmt.Errorf("failed to create PATCH request: %w", err)
	}
	req.Header.Set("Content-Type", "application/merge-patch+json")
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(tokenBytes)))

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("failed to patch Kubernetes Secret: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("Kubernetes API returned %d: %s", resp.StatusCode, body)
	}

	return nil
}

// kubeAPIAddress returns the API server's host and port as the kubelet declares
// them, or the API server's in-cluster DNS name when either is unset or blank.
func kubeAPIAddress() (host, port string) {
	host, port = EnvUnlessBlank("KUBERNETES_SERVICE_HOST"), EnvUnlessBlank("KUBERNETES_SERVICE_PORT")
	if host == "" || port == "" {
		return "kubernetes.default.svc", "443"
	}
	return host, port
}

// parsePrivateKey parses a PEM-encoded RSA private key.
func parsePrivateKey(pemData []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(pemData)
	if block == nil {
		return nil, fmt.Errorf("failed to decode PEM block")
	}
	return x509.ParsePKCS1PrivateKey(block.Bytes)
}

// id1TokenClaims extends jwt.RegisteredClaims with id1_boot_id so the
// on-wire JSON keeps the standard claim encodings (aud as array, etc.)
// untouched and only adds one extra key.
type id1TokenClaims struct {
	BootID string `json:"id1_boot_id"`
	// Device is the sovereign-key deviceId the token was minted for (empty for
	// ORCID/demo/refresh tokens). A resource server (e.g. annot8r) rate-limits per
	// (device, sub) so a curatorium cannot forge an arbitrary sub into another
	// curatorium's rate bucket - the device is bound to the caller's client cert CN
	// at registration + mint time.
	Device   string           `json:"device,omitempty"`
	AuthTime *jwt.NumericDate `json:"auth_time,omitempty"`
	// AMR is the authentication method reference: the mint-path provenance of
	// this token. ["orcid"] marks a real ORCID login; ["test"], ["demo"] and
	// ["sovereign"] mark the test-helper, demo and machine/service mint paths.
	// curatorium-backend reads this to decide whether a token may auto-provision
	// a brand-new user row (only a real login may).
	AMR []string `json:"amr,omitempty"`
	jwt.RegisteredClaims
}

// signJWT issues RS256 JWT with standard claims plus id1_boot_id.
// Claims: iss, sub, aud="curatorium-backend", iat, exp=iat+ttl, id1_boot_id, amr; header kid.
// The id1_boot_id claim is non-standard and used by curatorium-backend's
// Apollo token-exchange to detect pod restarts (see BootID doc comment).
// amr records the mint-path provenance (see id1TokenClaims.AMR); callers must
// pass it explicitly so a forgotten mint site fails to compile rather than
// silently minting a provenance-less token.
// Every subject receives the same TTL, jwtExpirationHours (1 hour).
func signJWT(orcidID string, amr []string, privateKey *rsa.PrivateKey, keyID string) (string, error) {
	return signJWTWithAuthTime(orcidID, "", amr, privateKey, keyID, time.Now())
}

// signJWTWithAuthTime issues a token carrying an explicit auth_time. The refresh
// endpoint passes the original auth_time forward so the 7-day session ceiling is
// measured from the real sovereign-key authentication, not from each renewal.
func signJWTWithAuthTime(orcidID, device string, amr []string, privateKey *rsa.PrivateKey, keyID string, authTime time.Time) (string, error) {
	now := time.Now()

	ttl := time.Hour * jwtExpirationHours

	claims := id1TokenClaims{
		BootID:   bootID,
		Device:   device,
		AuthTime: jwt.NewNumericDate(authTime),
		AMR:      amr,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    jwtIssuer(),
			Subject:   orcidID,
			Audience:  jwt.ClaimStrings{jwtAudience()},
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(ttl)),
		},
	}

	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = keyID

	return token.SignedString(privateKey)
}

// ValidateRS256JWT verifies an RS256 JWT signed by id1's own signing key.
// Used by sovereign register endpoints to authenticate re-registration requests.
// Returns jwt.RegisteredClaims (not the custom auth.Claims struct) because ORCID
// JWTs don't carry the Username field - only Subject (ORCID iD) matters here.
//
// Public key source priority (mirrors GetOrCreateSigningKey / getJWKS):
//  1. ID1_JWT_PRIVATE_KEY env var (Shape B primary - K8s Secret)
//  2. In-memory cache (path-3 fallback when KV was unavailable)
//  3. KV store pubKeyPath (legacy)
//
// The token must also be RS256, carry this instance's audience and issuer, and
// verify under the current key or, during the rotation overlap, the previous key.
func ValidateRS256JWT(tokenStr string, kvStore KeyValueStore) (jwt.RegisteredClaims, error) {
	verificationKeys, err := resolveVerificationKeys(kvStore)
	if err != nil {
		return jwt.RegisteredClaims{}, err
	}

	var claims jwt.RegisteredClaims
	token, err := jwt.ParseWithClaims(tokenStr, &claims, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodRSA); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", t.Header["alg"])
		}
		return verificationKeys, nil
	}, rs256ParserOptions()...)
	if err != nil {
		return claims, fmt.Errorf("JWT validation failed: %w", err)
	}
	if !token.Valid {
		return claims, fmt.Errorf("JWT is not valid")
	}
	return claims, nil
}

// resolveSigningPublicKey returns id1's current RSA public key from (in priority)
// the ID1_JWT_PRIVATE_KEY env var, the in-memory cache, or the legacy KV store.
func resolveSigningPublicKey(kvStore KeyValueStore) (*rsa.PublicKey, error) {
	// 1. Env var (Shape B primary)
	if envPEM := EnvUnlessBlank("ID1_JWT_PRIVATE_KEY"); envPEM != "" {
		if privKey, err := parsePrivateKey([]byte(envPEM)); err == nil {
			return &privKey.PublicKey, nil
		}
	}

	// 2. In-memory cache
	_memKeyMu.Lock()
	if _memPrivKey != nil {
		pk := &_memPrivKey.PublicKey
		_memKeyMu.Unlock()
		return pk, nil
	}
	_memKeyMu.Unlock()

	// 3. Legacy KV fallback
	pubPEM, err := kvStore.CmdGet(pubKeyPath)
	if err != nil || len(pubPEM) == 0 {
		return nil, fmt.Errorf("no signing public key found")
	}
	block, _ := pem.Decode(pubPEM)
	if block == nil {
		return nil, fmt.Errorf("failed to decode public key PEM")
	}
	pubKeyIface, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse public key: %w", err)
	}
	rsaPubKey, ok := pubKeyIface.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("public key is not RSA")
	}
	return rsaPubKey, nil
}

// previousPublicKeyPEM returns the entry at pubKeyPrevPath while it is within
// previousKeyOverlap of its rotatedAtHeader time, and nil otherwise. An absent,
// empty or unparseable entry, or one whose rotation time is missing or
// unreadable, means there is no previous key, never an error. This is the one
// age check behind both verification and JWKS publication.
func previousPublicKeyPEM(kvStore KeyValueStore) []byte {
	prevPEM, err := kvStore.CmdGet(pubKeyPrevPath)
	if err != nil || len(prevPEM) == 0 {
		return nil
	}
	block, _ := pem.Decode(prevPEM)
	if block == nil {
		return nil
	}
	rotatedAt, err := time.Parse(time.RFC3339, block.Headers[rotatedAtHeader])
	if err != nil || time.Since(rotatedAt) >= previousKeyOverlap {
		return nil
	}
	return prevPEM
}

// resolvePreviousSigningPublicKey returns the previous signing public key that
// previousPublicKeyPEM allows, or nil when there is none.
func resolvePreviousSigningPublicKey(kvStore KeyValueStore) *rsa.PublicKey {
	block, _ := pem.Decode(previousPublicKeyPEM(kvStore))
	if block == nil {
		return nil
	}
	pubKeyIface, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil
	}
	rsaPubKey, ok := pubKeyIface.(*rsa.PublicKey)
	if !ok {
		return nil
	}
	return rsaPubKey
}

// resolveVerificationKeys returns the keys a token may verify under: id1's
// current public key first, then the previous key during the rotation overlap.
func resolveVerificationKeys(kvStore KeyValueStore) (jwt.VerificationKeySet, error) {
	current, err := resolveSigningPublicKey(kvStore)
	if err != nil {
		return jwt.VerificationKeySet{}, err
	}
	keys := []jwt.VerificationKey{current}
	if previous := resolvePreviousSigningPublicKey(kvStore); previous != nil {
		keys = append(keys, previous)
	}
	return jwt.VerificationKeySet{Keys: keys}, nil
}

// rs256ParserOptions are the checks every RS256 validation applies on top of
// the signature: the algorithm is exactly RS256, and the token carries this
// instance's audience and issuer. With an expected audience or issuer set,
// the parser also refuses a token that omits the claim.
func rs256ParserOptions() []jwt.ParserOption {
	return []jwt.ParserOption{
		jwt.WithValidMethods([]string{"RS256"}),
		jwt.WithAudience(jwtAudience()),
		jwt.WithIssuer(jwtIssuer()),
	}
}

// ValidateRS256JWTID1Claims verifies signature + standard claims (incl. exp) and
// returns the full id1 claim set, including auth_time. golang-jwt/jwt/v5 rejects
// expired tokens by default. Claims unmarshalling is strict: a missing or
// non-numeric auth_time deserialises to nil (the refresh handler rejects nil).
// The token must also be RS256, carry this instance's audience and issuer, and
// verify under the current key or, during the rotation overlap, the previous key.
func ValidateRS256JWTID1Claims(tokenStr string, kvStore KeyValueStore) (id1TokenClaims, error) {
	verificationKeys, err := resolveVerificationKeys(kvStore)
	if err != nil {
		return id1TokenClaims{}, err
	}

	var claims id1TokenClaims
	token, err := jwt.ParseWithClaims(tokenStr, &claims, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodRSA); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", t.Header["alg"])
		}
		return verificationKeys, nil
	}, rs256ParserOptions()...)
	if err != nil {
		return claims, fmt.Errorf("JWT validation failed: %w", err)
	}
	if !token.Valid {
		return claims, fmt.Errorf("JWT is not valid")
	}
	return claims, nil
}

// rotateSigningKey moves current key to _system/priv/jwt-signing-key-prev and
// _system/pub/jwt-signing-key-prev, then generates a new current key.
// The previous public key carries its rotation time and stays in JWKS and in
// verification for previousKeyOverlap, so in-flight JWTs still validate. No
// production code calls this function. It writes the KV store only, so a signing
// key taken from ID1_JWT_PRIVATE_KEY or the in-memory cache keeps signing.
func rotateSigningKey(kvStore KeyValueStore) error {
	// Get current private key
	privPEM, err := kvStore.CmdGet(privKeyPath)
	if err != nil || len(privPEM) == 0 {
		return fmt.Errorf("no existing private key to rotate")
	}

	// Get current public key
	pubPEM, err := kvStore.CmdGet(pubKeyPath)
	if err != nil || len(pubPEM) == 0 {
		return fmt.Errorf("no existing public key to rotate")
	}

	// Stamp the outgoing public key with the time it is rotated out.
	pubBlock, _ := pem.Decode(pubPEM)
	if pubBlock == nil {
		return fmt.Errorf("failed to decode existing public key PEM")
	}
	pubBlock.Headers = map[string]string{rotatedAtHeader: time.Now().UTC().Format(time.RFC3339)}

	// Store current keys as previous
	if err := kvStore.CmdSet(privKeyPrevPath, privPEM); err != nil {
		return fmt.Errorf("failed to store previous private key: %w", err)
	}
	if err := kvStore.CmdSet(pubKeyPrevPath, pem.EncodeToMemory(pubBlock)); err != nil {
		return fmt.Errorf("failed to store previous public key: %w", err)
	}

	// Generate new key pair
	privateKey, err := rsa.GenerateKey(cryptoRandReader, 2048)
	if err != nil {
		return fmt.Errorf("failed to generate new RSA key: %w", err)
	}

	// Encode new keys to PEM
	newPrivPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(privateKey),
	})

	newPubBytes, err := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
	if err != nil {
		return fmt.Errorf("failed to marshal new public key: %w", err)
	}
	newPubPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PUBLIC KEY",
		Bytes: newPubBytes,
	})

	// Store new keys at primary paths
	if err := kvStore.CmdSet(privKeyPath, newPrivPEM); err != nil {
		return fmt.Errorf("failed to store new private key: %w", err)
	}
	if err := kvStore.CmdSet(pubKeyPath, newPubPEM); err != nil {
		return fmt.Errorf("failed to store new public key: %w", err)
	}

	return nil
}

// JWK represents a JSON Web Key (RFC 7517).
type JWK struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Kid string `json:"kid"`
	N   string `json:"n"`
	E   string `json:"e"`
	Alg string `json:"alg"`
}

// JWKS represents a JSON Web Key Set (RFC 7517).
type JWKS struct {
	Keys []JWK `json:"keys"`
}

// getJWKS returns JSON Web Key Set with current and previous public keys.
// Served at GET /pub/jwks.json.
//
// Under Shape B the JWT key is sourced from the ID1_JWT_PRIVATE_KEY env var
// populated from K8s Secret; the KV store may be empty (or unwritable if
// the /mnt emptyDir was removed). In that case we derive the public JWK
// directly from the env-loaded private key so the JWKS endpoint still
// publishes the current signer. The KV paths remain the fallback for the
// legacy path and for the rotation-overlap "previous" key.
func getJWKS(kvStore KeyValueStore) ([]byte, error) {
	jwks := JWKS{Keys: []JWK{}}

	// Prefer env-loaded private key (Shape B primary path): derive public JWK
	// directly rather than looking it up in the (possibly empty) KV store.
	if envPEM := EnvUnlessBlank("ID1_JWT_PRIVATE_KEY"); envPEM != "" {
		keyID := EnvUnlessBlank("ID1_JWT_KEY_ID")
		if privKey, err := parsePrivateKey([]byte(envPEM)); err == nil && keyID != "" {
			jwks.Keys = append(jwks.Keys, JWK{
				Kty: "RSA",
				Kid: keyID,
				Use: "sig",
				Alg: "RS256",
				N:   base64.RawURLEncoding.EncodeToString(privKey.N.Bytes()),
				E:   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(privKey.E)).Bytes()),
			})
		}
	} else {
		// Memory cache: populated under Shape B when KV is unavailable.
		_memKeyMu.Lock()
		memKey := _memPrivKey
		memID := _memKeyID
		_memKeyMu.Unlock()
		if memKey != nil && memID != "" {
			jwks.Keys = append(jwks.Keys, JWK{
				Kty: "RSA",
				Kid: memID,
				Use: "sig",
				Alg: "RS256",
				N:   base64.RawURLEncoding.EncodeToString(memKey.N.Bytes()),
				E:   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(memKey.E)).Bytes()),
			})
		} else {
			// Legacy path: read current public key from KV store.
			currentPubPEM, err := kvStore.CmdGet(pubKeyPath)
			if err == nil && len(currentPubPEM) > 0 {
				if jwk, err := pemToJWK(currentPubPEM); err == nil {
					jwk.Use = "sig"
					jwk.Alg = "RS256"
					jwks.Keys = append(jwks.Keys, *jwk)
				}
			}
		}
	}

	// Previous public key (for rotation overlap) always comes from KV.
	if prevPubPEM := previousPublicKeyPEM(kvStore); prevPubPEM != nil {
		if jwk, err := pemToJWK(prevPubPEM); err == nil {
			jwk.Use = "sig"
			jwk.Alg = "RS256"
			jwks.Keys = append(jwks.Keys, *jwk)
		}
	}

	return json.Marshal(jwks)
}

// pemToJWK converts a PEM-encoded public key to JWK format.
func pemToJWK(pemData []byte) (*JWK, error) {
	block, _ := pem.Decode(pemData)
	if block == nil {
		return nil, fmt.Errorf("failed to decode PEM block")
	}

	pubInterface, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse public key: %w", err)
	}

	rsaPubKey, ok := pubInterface.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("not an RSA public key")
	}

	kid := computeKeyID(rsaPubKey)

	return &JWK{
		Kty: "RSA",
		Kid: kid,
		N:   base64.RawURLEncoding.EncodeToString(rsaPubKey.N.Bytes()),
		E:   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(rsaPubKey.E)).Bytes()),
	}, nil
}

// computeKeyID computes SHA-256 JWK Thumbprint (RFC 7638) from public key.
// Returns base64url-encoded 43-character string.
func computeKeyID(pubKey *rsa.PublicKey) string {
	// RFC 7638 JWK Thumbprint for RSA key
	// The input is the JWK representation of the key
	jwk := map[string]interface{}{
		"kty": "RSA",
		"n":   base64.RawURLEncoding.EncodeToString(pubKey.N.Bytes()),
		"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pubKey.E)).Bytes()),
	}

	// Canonicalize using JSON deterministic serialization
	// We need the precise RFC 7638 format: {"e":"...","kty":"RSA","n":"..."}
	// Keys must be in lexicographic order
	jwkBytes := []byte(`{"e":"` + jwk["e"].(string) + `","kty":"RSA","n":"` + jwk["n"].(string) + `"}`)

	hash := sha256.Sum256(jwkBytes)
	return base64.RawURLEncoding.EncodeToString(hash[:])
}
