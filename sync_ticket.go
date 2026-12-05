// apps/id1/sync_ticket.go
//
// group: auth
// tags: sync, websocket, ticket, single-use
// summary: KV namespace and lifetime of single-use sync tickets.
//
//

package id1

const (
	// syncTicketPrefix is the id1 KV namespace for in-flight sync tickets. Its Id
	// segment equals syncTicketPrefix so the TTL-scheduled delete self-authorizes in
	// dotAfter (auth(syncTicketPrefix, del) -> Key.Id == syncTicketPrefix), mirroring
	// the _authstate pattern. The leading underscore cannot collide with an ORCID iD.
	syncTicketPrefix = "_syncticket"
	// syncTicketTTL bounds a ticket's lifetime; a client mints one immediately
	// before connecting, so a short window is ample and keeps the blast radius small
	// if a ticket ever leaks (it is also single-use - burned on the /sync upgrade).
	syncTicketTTL = "60" // seconds
)
