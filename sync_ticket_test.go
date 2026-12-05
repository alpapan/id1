// apps/id1/sync_ticket_test.go
//
// group: auth
// tags: sync, ticket, single-use, testing
// summary: Tests that a stored sync ticket expires.
//
//

package id1

import (
	"testing"
	"time"
)

// TestSyncTicketGarbageCollectedByDotAfter verifies the TTL-scheduled delete of a sync
// ticket is authorized (correct x-id) and that dotAfter sweeps an expired ticket off disk.
// This proves the ticket's x-id equals its key's first segment (_syncticket) so the
// TTL self-authorizes; a wrong x-id would leave a "single-use, 60s" ticket KV-resident
// and usable indefinitely, which nothing else here would catch. Mirrors the _authstate
// sibling TestOrcidStateGarbageCollectedByDotAfter.
func TestSyncTicketGarbageCollectedByDotAfter(t *testing.T) {
	originalDbpath := dbpath
	dbpath = t.TempDir()
	t.Cleanup(func() { dbpath = originalDbpath })

	// Seed a ticket with a 1-second TTL under the ticket namespace and x-id.
	if _, err := CmdSet(mustKK(t, syncTicketPrefix, "gc-ticket"),
		map[string]string{"ttl": "1", "x-id": syncTicketPrefix},
		[]byte("0000-0001-2345-6789")).execUnauthorised(); err != nil {
		t.Fatalf("seed with ttl: %v", err)
	}
	if data, err := CmdGet(mustKK(t, syncTicketPrefix, "gc-ticket")).execUnauthorised(); err != nil || len(data) == 0 {
		t.Fatal("ticket should be present immediately after seeding")
	}

	// ttdMs = now + 1000 (cmd_set.go); dotAfter only fires once now > ttdMs.
	time.Sleep(1100 * time.Millisecond)
	dotAfter(dbpath)

	if _, err := CmdGet(mustKK(t, syncTicketPrefix, "gc-ticket")).execUnauthorised(); err == nil {
		t.Error("expired sync ticket was not garbage-collected by dotAfter (check x-id authorization)")
	}
}
