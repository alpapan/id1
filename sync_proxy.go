// apps/id1/sync_proxy.go
//
// group: middleware
// tags: websocket, proxy, automerge, sync
// summary: WebSocket proxy for real-time collaborative sync server.
// Relays bidirectional frames between browser and Automerge sync backend.
//
//

package id1

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"

	"github.com/gorilla/websocket"
)

// SyncProxy creates a WebSocket reverse proxy for Automerge sync requests.
// target is host:port, e.g. "automerge-sync-server:8100".
// The /sync path prefix is stripped so the sync server receives connections at /.
//
// Uses gorilla/websocket on both sides for proper bidirectional frame relay,
// rather than httputil.ReverseProxy which doesn't handle WebSocket streaming.
//
// Auth: every upgrade must present a valid single-use report-scoped or grid-scoped
// ?ticket= minted by HandleInternalSyncTicket - without one, an anonymous internet
// caller cannot reach the collaborative document content. An unscoped ticket (a
// stored value that is a bare subject) is refused with 403. The ticket lives in the
// id1 KV and is burned via a delete-first CmdDel on the leaf key (a single-winner
// atomic unlink).
func SyncProxy(target string, kvStore KeyValueStore) (http.HandlerFunc, error) {
	scheme := "ws"
	var tlsConfig *tls.Config

	transport, err := BuildTLSTransport()
	if err != nil {
		return nil, fmt.Errorf("sync proxy TLS transport: %w", err)
	}
	if transport != nil {
		scheme = "wss"
		tlsConfig = transport.TLSClientConfig
	}

	backendURL, err := url.Parse(scheme + "://" + target)
	if err != nil {
		return nil, fmt.Errorf("invalid AUTOMERGE_SYNC_SERVER: %w", err)
	}

	clientUpgrader := websocket.Upgrader{
		CheckOrigin:     checkBrowserOrigin,
		ReadBufferSize:  65536,
		WriteBufferSize: 65536,
	}

	return func(w http.ResponseWriter, r *http.Request) {
		// Refuse a foreign Origin BEFORE the ticket is read or burned, so a
		// cross-origin request cannot consume the single-use ticket.
		if !checkBrowserOrigin(r) {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		// Authenticate the upgrade with a single-use ticket (browsers cannot attach
		// an Authorization header to a WebSocket handshake). Reject an empty ticket
		// BEFORE the KV delete: KK(syncTicketPrefix, "") normalises to the bare
		// _syncticket directory, whose delete would os.RemoveAll every live ticket.
		ticket := r.URL.Query().Get("ticket")
		if ticket == "" {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		ticketKey, keyErr := KK(syncTicketPrefix, ticket)
		if keyErr != nil {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		// Recover the ticket's value BEFORE burning it. This CmdGet's result decides nothing -
		// the CmdDel below remains the sole gate: a CmdGet-presence-then-CmdDel sequence would
		// be a TOCTOU where two upgrades could both pass. We read first only so the value is
		// available AFTER we have already won the delete.
		ticketValueBytes, _ := CmdGet(ticketKey).execUnauthorised()

		// Burn atomically by delete-first: the ticket is a leaf key, so Command.del
		// takes the os.Remove branch - a single-winner atomic unlink. Allow the
		// upgrade ONLY if this call won the delete (err == nil); the loser of a
		// concurrent burn, an unknown ticket, an expired (TTL-swept) ticket, and a
		// ".." traversal (rejected by keyWithinRoot) all return a non-nil error.
		if _, err := CmdDel(ticketKey).execUnauthorised(); err != nil {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}

		// Parse the recovered value. The admissible shape is the report-or-grid-
		// scoped JSON HandleInternalSyncTicket stores. Try JSON first; fall back
		// to treating the raw bytes as a plain subject, an unscoped ticket
		// (always refused below). An empty subject in either shape aborts the upgrade
		// rather than proceeding unauthenticated.
		var subject, scope string
		var reportID int64
		var verdict string
		var automergeID string
		var reportValue syncTicketReportValue
		if err := json.Unmarshal(ticketValueBytes, &reportValue); err == nil && reportValue.Subject != "" {
			subject = reportValue.Subject
			scope = reportValue.Scope
			reportID = reportValue.ReportID
			verdict = reportValue.Verdict
			automergeID = reportValue.AutomergeID
		} else if len(ticketValueBytes) > 0 {
			subject = string(ticketValueBytes)
			scope = "unscoped"
		}
		if subject == "" {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		if scope == "grid" && automergeID == "" {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		// The backend's admission rule (automerge-sync-server) refuses an
		// unscoped assertion unconditionally, whatever binding it is checked
		// against - so an unscoped ticket can never lead to an admitted
		// connection. Reject it here, before the client-facing upgrade, so
		// the browser sees a plain 403 rather than a 101 that is torn down a
		// moment later once the backend dial is refused.
		if scope == "unscoped" {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}

		assertion, err := mintSyncAssertion(kvStore, subject, scope, reportID, verdict, automergeID)
		if err != nil {
			log.Printf("[sync-proxy] failed to mint sync assertion: %v", err)
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}

		// Upgrade the inbound (browser -> id1) connection
		clientConn, err := clientUpgrader.Upgrade(w, r, nil)
		if err != nil {
			log.Printf("[sync-proxy] client upgrade failed: %v", err)
			return
		}
		defer clientConn.Close()
		// A client message larger than the key/value body cap makes the next read
		// fail (close code 1009), which ends the relay, so one authenticated client
		// cannot make id1 buffer or forward an arbitrarily large message.
		clientConn.SetReadLimit(KVBodyLimitBytes)

		// Dial the backend (id1 -> automerge-sync-server), attaching the signed
		// assertion as a header - a server-side handshake id1 controls, which a
		// browser cannot set on a WebSocket upgrade.
		dialer := websocket.Dialer{}
		if tlsConfig != nil {
			dialer.TLSClientConfig = tlsConfig
		}
		assertionHeader := http.Header{"X-Curatorium-Sync-Assertion": []string{assertion}}
		backendConn, resp, err := dialer.Dial(backendURL.String()+"/", assertionHeader)
		if err != nil {
			if resp != nil {
				log.Printf("[sync-proxy] backend dial failed (HTTP %d): %v", resp.StatusCode, err)
			} else {
				log.Printf("[sync-proxy] backend dial failed: %v", err)
			}
			return
		}
		defer backendConn.Close()

		log.Printf("[sync-proxy] connected %s -> %s", r.RemoteAddr, backendURL.Host)

		errc := make(chan error, 2)

		// client -> backend
		go func() {
			errc <- pumpFrames(clientConn, backendConn)
		}()

		// backend -> client
		go func() {
			errc <- pumpFrames(backendConn, clientConn)
		}()

		// Wait for either direction to close
		<-errc
	}, nil
}

// pumpFrames copies WebSocket frames from src to dst until an error or close.
func pumpFrames(src, dst *websocket.Conn) error {
	for {
		msgType, reader, err := src.NextReader()
		if err != nil {
			return err
		}
		writer, err := dst.NextWriter(msgType)
		if err != nil {
			return err
		}
		if _, err := io.Copy(writer, reader); err != nil {
			return err
		}
		if err := writer.Close(); err != nil {
			return err
		}
	}
}
