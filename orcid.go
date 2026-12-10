// apps/id1/orcid.go
//
// group: auth
// tags: orcid, oauth, authentication
// summary: ORCID OAuth 2.0 integration for federated identity authentication.
// Handles OAuth callback, token exchange, and ORCID profile data retrieval.
//
//

package id1

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/oauth2"
)

// stateKeyPrefix is the id1 KV namespace for in-flight ORCID CSRF state. The
// leading underscore cannot collide with an ORCID iD (which must match
// orcidIDPattern) or a service identity, and it makes the Id segment of a state
// key equal to stateKeyPrefix - so the TTL-scheduled delete self-authorizes in
// dotAfter (auth(stateKeyPrefix, del) -> Key.Id == stateKeyPrefix).
const stateKeyPrefix = "_authstate"

// stateEntry records when a CSRF state token was created and the PKCE verifier.
type stateEntry struct {
	created     time.Time
	verifier    string
	redirectURI string // post-JWT frontend redirect target
	bind        string // digest of the browser binding nonce (see bindingDigest)
}

// stateEntryWire is the JSON-serialisable form of stateEntry persisted in the id1
// KV store (stateEntry's fields are unexported). Persisting the state lets an
// in-flight ORCID login survive an id1 pod restart - the in-memory map did not.
type stateEntryWire struct {
	Created     time.Time `json:"created"`
	Verifier    string    `json:"verifier"`
	RedirectURI string    `json:"redirect_uri"`
	Bind        string    `json:"bind"`
}

const (
	// bindCookieName carries the browser binding nonce from /auth/orcid through
	// /auth/orcid/callback to /auth/orcid/exchange. Without it, the state
	// parameter alone only proves a login was started somewhere, not by the
	// browser now finishing it (login CSRF).
	bindCookieName = "id1_orcid_bind"
	// bindCookiePath scopes the cookie to the three ORCID routes.
	bindCookiePath = "/auth/orcid"
)

// generateBinding returns a fresh browser binding nonce (256 bits, unpadded
// base64url) for the cookie.
func generateBinding() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("failed to generate browser binding: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// bindingDigest is what the KV stores in place of the nonce, so a read of the
// store never yields a value a browser could present.
func bindingDigest(nonce string) string {
	sum := sha256.Sum256([]byte(nonce))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// requestBindingMatches reports whether the request carries a binding cookie
// whose digest equals want. An absent cookie, a duplicated cookie, an empty
// value or an empty want never matches.
func requestBindingMatches(r *http.Request, want string) bool {
	if want == "" {
		return false
	}
	// Exactly one cookie: a host under a shared parent domain can plant a second
	// cookie of this name, and which one a server sees first is not the
	// server's choice. Ambiguity fails closed.
	var c *http.Cookie
	for _, candidate := range r.Cookies() {
		if candidate.Name != bindCookieName {
			continue
		}
		if c != nil {
			return false
		}
		c = candidate
	}
	if c == nil || c.Value == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(bindingDigest(c.Value)), []byte(want)) == 1
}

// bindCookie builds the binding cookie. maxAge < 0 deletes it. Secure follows
// the scheme of the registered callback URL, the one deployment fact that says
// whether browsers reach id1 over https.
func (h *OrcidHandler) bindCookie(value string, maxAge int) *http.Cookie {
	secure := false
	if u, err := url.Parse(h.oauth2Config.RedirectURL); err == nil {
		secure = u.Scheme == "https"
	}
	return &http.Cookie{
		Name:     bindCookieName,
		Value:    value,
		Path:     bindCookiePath,
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	}
}

// orcidIDPattern validates ORCID iD format: XXXX-XXXX-XXXX-XXX[X|digit]
var orcidIDPattern = regexp.MustCompile(`^\d{4}-\d{4}-\d{4}-\d{3}[\dX]$`)

// stateTokenPattern matches exactly the base64.URLEncoding output of generateState
// (URL-safe alphabet + optional padding). Used to validate the attacker-controlled
// `state` callback parameter before it is used as a KV key segment, so it cannot
// contain "/" or "." path-traversal characters.
var stateTokenPattern = regexp.MustCompile(`^[A-Za-z0-9_-]+={0,2}$`)

// OrcidHandler handles the ORCID plain-OAuth2 authorization flow.
// ORCID is plain OAuth2, not OIDC.
//
// CSRF state is persisted in the id1 KV store (keyed under stateKeyPrefix) with a
// stateTTL, not in process memory, so an in-flight login survives an id1 pod
// restart. HandleCallback rejects states older than stateTTL as defense-in-depth
// even before the dotAfter sweeper collects them.
type OrcidHandler struct {
	oauth2Config *oauth2.Config
	frontendURL  string
	kvStore      KeyValueStore
	stateTTL     time.Duration // must be set to 5 * time.Minute

	// exchangeTimeout bounds each individual token-exchange HTTP round trip to
	// ORCID's token endpoint (see orcidExchangeHTTPTimeout). It is independent
	// of maxExchangeAttempts' backoff, which governs the wait BETWEEN
	// attempts, not any one attempt's own duration. Zero means "use
	// orcidExchangeHTTPTimeout" - production code (NewOrcidHandler) always
	// sets it explicitly; a test may inject a much shorter bound.
	exchangeTimeout time.Duration

	// pause waits out the backoff between token-exchange attempts. Nil means
	// time.Sleep, which NewOrcidHandler leaves in place; a test whose subject
	// is not the backoff may inject a pause that returns at once.
	pause func(time.Duration)
}

// ConfiguredOrcidHandler returns the ORCID sign-in handler the environment
// configures. Without both ORCID_CLIENT_ID and ORCID_CLIENT_SECRET sign-in is
// off: it returns no handler and no error. With both, every other setting
// NewOrcidHandler reads is required, and its error must stop the process.
func ConfiguredOrcidHandler(kvStore KeyValueStore) (*OrcidHandler, error) {
	if EnvUnlessBlank("ORCID_CLIENT_ID") == "" || EnvUnlessBlank("ORCID_CLIENT_SECRET") == "" {
		return nil, nil
	}
	return NewOrcidHandler(kvStore)
}

// NewOrcidHandler builds an OrcidHandler from environment variables. All of
// these are required and have no default; a blank value counts as unset:
//   - ORCID_CLIENT_ID, ORCID_CLIENT_SECRET
//   - ORCID_ISSUER_URL: base URL of ORCID's OAuth endpoints
//   - ORCID_REDIRECT_URL: absolute callback URL registered with ORCID, ending
//     /auth/orcid/callback
//   - FRONTEND_URL: absolute http(s) URL the browser lands on after ORCID
//     authentication; its origin is the only one a redirect_uri may name
func NewOrcidHandler(kvStore KeyValueStore) (*OrcidHandler, error) {
	issuerURL := EnvUnlessBlank("ORCID_ISSUER_URL")
	if issuerURL == "" {
		return nil, fmt.Errorf("ORCID_ISSUER_URL is required")
	}
	clientID := EnvUnlessBlank("ORCID_CLIENT_ID")
	if clientID == "" {
		return nil, fmt.Errorf("ORCID_CLIENT_ID is required")
	}
	clientSecret := EnvUnlessBlank("ORCID_CLIENT_SECRET")
	if clientSecret == "" {
		return nil, fmt.Errorf("ORCID_CLIENT_SECRET is required")
	}

	redirectURL := EnvUnlessBlank("ORCID_REDIRECT_URL")
	if redirectURL == "" {
		return nil, fmt.Errorf("ORCID_REDIRECT_URL is required")
	}
	frontendURL := EnvUnlessBlank("FRONTEND_URL")
	if frontendURL == "" {
		return nil, fmt.Errorf("FRONTEND_URL is required")
	}
	// The value is not echoed: a URL can carry credentials.
	if u, err := url.Parse(frontendURL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return nil, fmt.Errorf("FRONTEND_URL must be an absolute http or https URL with a host")
	}

	return &OrcidHandler{
		oauth2Config: &oauth2.Config{
			ClientID:     clientID,
			ClientSecret: clientSecret,
			Endpoint: oauth2.Endpoint{
				AuthURL:  issuerURL + "/oauth/authorize",
				TokenURL: issuerURL + "/oauth/token",
			},
			RedirectURL: redirectURL,
			Scopes:      []string{"/authenticate"},
		},
		frontendURL:     frontendURL,
		kvStore:         kvStore,
		stateTTL:        5 * time.Minute,
		exchangeTimeout: orcidExchangeHTTPTimeout,
	}, nil
}

// generateState returns a cryptographically secure random state token
// encoded as URL-safe base64.
func generateState() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("failed to generate CSRF state: %w", err)
	}
	return base64.URLEncoding.EncodeToString(b), nil
}

// HandleBegin starts the ORCID OAuth2 authorization flow. It generates a CSRF
// state token, PKCE verifier, persists the state and verifier in the id1 KV store
// with a TTL, and redirects the browser to ORCID for authorization.
func (h *OrcidHandler) HandleBegin(w http.ResponseWriter, r *http.Request) {
	state, err := generateState()
	if err != nil {
		http.Error(w, "internal error generating auth state", http.StatusInternalServerError)
		return
	}

	verifier := oauth2.GenerateVerifier()

	// Read redirect_uri from query param with validation
	redirectURI := r.URL.Query().Get("redirect_uri")
	if redirectURI == "" {
		redirectURI = h.frontendURL
	} else {
		// SECURITY: the login code is appended to the redirect target, so only a
		// redirect_uri on frontendURL's origin is accepted. Compare the parsed
		// origin (scheme + host + port), never a string prefix; anything else,
		// a malformed URL included, falls back to frontendURL.
		parsedRedirect, rErr := url.Parse(redirectURI)
		parsedFrontend, fErr := url.Parse(h.frontendURL)
		if rErr != nil || fErr != nil || parsedRedirect.Scheme != parsedFrontend.Scheme || parsedRedirect.Host != parsedFrontend.Host {
			redirectURI = h.frontendURL
		}
	}

	nonce, err := generateBinding()
	if err != nil {
		http.Error(w, "internal error generating auth state", http.StatusInternalServerError)
		return
	}

	wire, err := json.Marshal(stateEntryWire{
		Created:     time.Now(),
		Verifier:    verifier,
		RedirectURI: redirectURI,
		Bind:        bindingDigest(nonce),
	})
	if err != nil {
		http.Error(w, "internal error encoding auth state", http.StatusInternalServerError)
		return
	}
	// Persist the CSRF state in the id1 KV store with a TTL so an in-flight login
	// survives an id1 pod restart. x-id == stateKeyPrefix so the TTL-scheduled
	// delete self-authorizes in dotAfter.
	ttlSeconds := strconv.Itoa(int(h.stateTTL.Seconds()))
	stateStoreKey, err := KK(stateKeyPrefix, state)
	if err != nil {
		http.Error(w, "internal error encoding auth state", http.StatusInternalServerError)
		return
	}
	if _, err := CmdSet(stateStoreKey, map[string]string{"ttl": ttlSeconds, "x-id": stateKeyPrefix}, wire).execUnauthorised(); err != nil {
		// err comes from the KV store's own Set failure (e.g. disk/permission
		// error), never from request input, so it carries no secret material.
		log.Printf("orcid state store failed: %s", truncatedLogValue(err.Error()))
		http.Error(w, "internal error storing auth state", http.StatusInternalServerError)
		return
	}

	// Bind this login to the browser that started it: only a request carrying
	// this cookie can finish it at the callback and redeem its login code.
	http.SetCookie(w, h.bindCookie(nonce, int(h.stateTTL.Seconds())))
	http.Redirect(w, r, h.oauth2Config.AuthCodeURL(state, oauth2.S256ChallengeOption(verifier)), http.StatusFound)
}

// maxExchangeAttempts bounds the token-exchange retry loop below - a single
// constant so the loop bound, the backoff cutoff and the "%d/%d" log line
// cannot silently drift apart from each other.
const maxExchangeAttempts = 3

// orcidExchangeHTTPTimeout is the production bound for a single token-exchange
// HTTP round trip to ORCID's token endpoint. Go's default HTTP transport has
// no per-request timeout of its own, so a stalled or silently dropped
// connection otherwise blocks until the OS-level TCP connect timeout - a
// multi-minute hang on what should be a fast external call. 15s is generous
// for a healthy IdP round trip while keeping each of maxExchangeAttempts'
// attempts bounded to seconds, not minutes. Combined with the fixed backoff
// below (1s+2s between attempts), a fully unresponsive endpoint now costs
// HandleCallback at most maxExchangeAttempts*orcidExchangeHTTPTimeout + 3s
// (about 48s at the current maxExchangeAttempts=3) rather than blocking
// unboundedly.
const orcidExchangeHTTPTimeout = 15 * time.Second

// maxLoggedValueLen bounds how much of a third-party error string reaches the
// log: ORCID's raw-body fallback error can carry up to a 1 MiB response body,
// and dumping that verbatim would flood id1's logs on an ORCID-side outage.
const maxLoggedValueLen = 500

// truncatedLogValue returns s capped at maxLoggedValueLen and quoted onto a
// single line (%q escapes newlines and control characters), so a multi-line
// or oversized third-party error cannot break one-entry-per-line log parsing.
func truncatedLogValue(s string) string {
	truncated := len(s) > maxLoggedValueLen
	if truncated {
		s = s[:maxLoggedValueLen]
	}
	quoted := strconv.Quote(s)
	if truncated {
		quoted += "...(truncated)"
	}
	return quoted
}

// HandleCallback validates the CSRF state (including TTL), deletes it from the
// store, exchanges the authorization code for a token using PKCE verifier,
// extracts the ORCID iD from the token response via token.Extra("orcid"),
// validates it matches the ORCID format, signs an id1 JWT and stores it under a
// one-time login code (see HandleExchange). It redirects to the redirect target
// with ?code=<login code>; the JWT itself never appears in the URL or the answer.
// With neither a stored redirect target nor a frontend URL it answers 500.
func (h *OrcidHandler) HandleCallback(w http.ResponseWriter, r *http.Request) {
	state := r.URL.Query().Get("state")
	if state == "" {
		http.Error(w, "missing state parameter", http.StatusBadRequest)
		return
	}
	// SECURITY: state is attacker-controlled and becomes a KV key segment below.
	// Reject anything that is not the exact base64.URLEncoding charset generateState
	// produces - this excludes "/" and "." so a crafted state cannot path-traverse
	// out of the _authstate namespace into other KV keys via CmdGet/CmdDel.
	if !stateTokenPattern.MatchString(state) {
		http.Error(w, "invalid state", http.StatusBadRequest)
		return
	}

	stateKey, keyErr := KK(stateKeyPrefix, state)
	if keyErr != nil {
		http.Error(w, "invalid state", http.StatusBadRequest)
		return
	}
	data, getErr := CmdGet(stateKey).execUnauthorised()
	if getErr != nil || len(data) == 0 {
		http.Error(w, "invalid state", http.StatusBadRequest)
		return
	}
	// Single-use: consume the state immediately. Best-effort - if the delete fails
	// the TTL sweeper (dotAfter) still collects it, and the created check below is a
	// defense-in-depth backstop.
	if _, delErr := CmdDel(stateKey).execUnauthorised(); delErr != nil {
		// err comes from the KV store's own Del failure, never from request
		// input, so it carries no secret material. Logged, not fatal - the
		// TTL sweeper still reclaims the key, per the comment above.
		log.Printf("orcid state delete failed (non-fatal, TTL sweeper will reclaim): %s", truncatedLogValue(delErr.Error()))
	}

	var wire stateEntryWire
	if err := json.Unmarshal(data, &wire); err != nil {
		// err is a JSON decode error describing OUR OWN stored struct shape, not
		// request input, so it carries no secret material.
		log.Printf("orcid state unmarshal failed: %s", truncatedLogValue(err.Error()))
		http.Error(w, "invalid state", http.StatusBadRequest)
		return
	}
	entry := stateEntry{created: wire.Created, verifier: wire.Verifier, redirectURI: wire.RedirectURI, bind: wire.Bind}

	if time.Since(entry.created) > h.stateTTL {
		http.Error(w, "state expired", http.StatusBadRequest)
		return
	}

	// SECURITY: the callback must come from the browser that began this login.
	// Otherwise an attacker who started a login and authenticated as themselves
	// could hand the callback URL to a victim and sign the victim in as the
	// attacker. The state is already consumed above, so a refused attempt
	// cannot be retried by anyone.
	if !requestBindingMatches(r, entry.bind) {
		log.Printf("orcid callback refused: browser binding cookie missing or not matching the login that began")
		http.Error(w, "invalid state", http.StatusBadRequest)
		return
	}

	code := r.URL.Query().Get("code")
	if code == "" {
		http.Error(w, "missing code parameter", http.StatusBadRequest)
		return
	}

	// Bound each attempt's own HTTP round trip so a dropped/stalled connection
	// fails fast instead of blocking on the OS-level TCP connect timeout (see
	// orcidExchangeHTTPTimeout). This does not change the deliberate backoff
	// between attempts below - it only bounds one attempt's own duration.
	exchangeTimeout := h.exchangeTimeout
	if exchangeTimeout <= 0 {
		exchangeTimeout = orcidExchangeHTTPTimeout
	}
	exchangeHTTPClient := &http.Client{Timeout: exchangeTimeout}
	exchangeCtx := context.WithValue(r.Context(), oauth2.HTTPClient, exchangeHTTPClient)

	// Exchange with exponential backoff retry (maxExchangeAttempts attempts, max 3 seconds)
	var token *oauth2.Token
	var err error
	for attempt := 0; attempt < maxExchangeAttempts; attempt++ {
		token, err = h.oauth2Config.Exchange(exchangeCtx, code, oauth2.VerifierOption(entry.verifier))
		if err == nil {
			break
		}

		// err derives only from ORCID's own response (an RFC 6749
		// error/error_description pair, or its raw status/body) or from the
		// outbound transport error - never from our request fields - so it
		// cannot carry the client secret, the authorization code or the PKCE
		// verifier. Logged per attempt: a transient failure on an early
		// attempt is the informative one, and the code is single-use, so a
		// later retry's error can mask it once the code has been consumed.
		log.Printf("orcid token exchange attempt %d/%d failed: %s", attempt+1, maxExchangeAttempts, truncatedLogValue(err.Error()))

		// Retry on any error
		if attempt < maxExchangeAttempts-1 {
			// Exponential backoff: 1s, 2s (doubling each time)
			backoffMs := time.Duration(math.Pow(2, float64(attempt))*1000) * time.Millisecond
			if h.pause != nil {
				h.pause(backoffMs)
			} else {
				time.Sleep(backoffMs)
			}
		}
	}

	if err != nil {
		http.Error(w, "token exchange failed", http.StatusInternalServerError)
		return
	}

	orcidID, _ := token.Extra("orcid").(string)

	if orcidID == "" {
		http.Error(w, "ORCID iD missing from token response", http.StatusBadGateway)
		return
	}

	// Validate ORCID iD format: XXXX-XXXX-XXXX-XXX[X|digit]
	if !orcidIDPattern.MatchString(orcidID) {
		http.Error(w, "invalid ORCID iD format", http.StatusBadRequest)
		return
	}

	// SECURITY: an ORCID login never signs in as one of the deployment's own
	// accounts. Refused before any device key is touched or any token is signed.
	if isReservedOrcidBlock(orcidID) {
		log.Printf("orcid callback refused: token response named an iD in the reserved block")
		http.Error(w, "ORCID iD is reserved", http.StatusForbidden)
		return
	}

	// Get or create signing key for RS256 JWT
	keyID, privKey, err := GetOrCreateSigningKey(h.kvStore)
	if err != nil {
		// err comes from the KV store or key-generation internals, never from
		// request input, so it carries no secret material.
		log.Printf("orcid signing key retrieval failed: %s", truncatedLogValue(err.Error()))
		http.Error(w, "Failed to get signing key", http.StatusInternalServerError)
		return
	}

	// Refresh TTL on ALL device keys for this user.
	// ORCID proves user identity -> all devices benefit. Read through the
	// store root so a symlinked pub/keys directory is refused rather than
	// followed.
	if entries, err := readDeviceKeysDir(orcidID); err == nil {
		for _, entry := range entries {
			if entry.IsDir() || strings.HasPrefix(entry.Name(), ".") || strings.HasSuffix(entry.Name(), ".name") {
				continue
			}
			deviceKey, err := KK(orcidID, "pub", "keys", entry.Name())
			if err != nil {
				continue
			}
			if data, err := CmdGet(deviceKey).execUnauthorised(); err == nil && len(data) > 0 {
				CmdSet(deviceKey, map[string]string{"x-id": orcidID, "ttl": "604800"}, data).execUnauthorised()
			}
		}
	}

	// Sign JWT with ORCID iD as subject. amr=["orcid"] marks a real, proven
	// ORCID login - the only provenance the starlette will auto-provision a new
	// user row from (see curatorium-starlette JIT-provisioning gate).
	jwtToken, err := signJWT(orcidID, []string{"orcid"}, privKey, keyID)
	if err != nil {
		// err comes from the RSA signing internals (key/algorithm state), never
		// from request input, so it carries no secret material - never the
		// private key itself.
		log.Printf("orcid JWT signing failed: %s", truncatedLogValue(err.Error()))
		http.Error(w, "Failed to sign JWT", http.StatusInternalServerError)
		return
	}

	// Determine redirect target: use stored redirect_uri if available, fall back to frontendURL
	redirectTarget := entry.redirectURI
	if redirectTarget == "" {
		redirectTarget = h.frontendURL
	}

	if redirectTarget == "" {
		log.Printf("orcid callback refused: no redirect target to hand the login code to")
		http.Error(w, "no redirect target", http.StatusInternalServerError)
		return
	}

	// Hand the browser a one-time code, never the JWT: a JWT in a redirect URL is
	// written to browser history, server logs and the Referer header. The code is
	// redeemed once at /auth/orcid/exchange (HandleExchange).
	loginCode, codeErr := storeOrcidLoginCode(jwtToken, entry.bind)
	if codeErr != nil {
		// codeErr comes from the OS random source or the KV store's own Set,
		// never from request input, and it never carries the JWT. A failed
		// store leaves no redeemable code, so a key path in the message is not
		// a credential.
		log.Printf("orcid login code store failed: %s", truncatedLogValue(codeErr.Error()))
		http.Error(w, "Failed to issue login code", http.StatusInternalServerError)
		return
	}

	// Append the code parameter, handling cases where redirectTarget already contains a query string
	sep := "?"
	if strings.Contains(redirectTarget, "?") {
		sep = "&"
	}
	// Re-issue the same binding for the exchange step, for as long as the code lives.
	bindingNonce, _ := r.Cookie(bindCookieName) // present: requestBindingMatches accepted exactly one
	http.SetCookie(w, h.bindCookie(bindingNonce.Value, int(orcidCodeLifetime.Seconds())))
	http.Redirect(w, r, redirectTarget+sep+"code="+url.QueryEscape(loginCode), http.StatusFound)
}
