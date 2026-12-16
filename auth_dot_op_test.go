// apps/id1/auth_dot_op_test.go
//
// group: auth
// tags: authentication, delegation, testing
// summary: Tests for auth-dot-op permission delegation logic.
//
//

package id1

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
)

func setup(t *testing.T) {
	tmpDir := t.TempDir()
	originalDbpath := dbpath
	dbpath = tmpDir
	t.Cleanup(func() { dbpath = originalDbpath })

	// Set up test data structure:
	// - test0 is a root namespace with pub/key endpoint
	// - test0/pub/tags/Robot is a resource that requires "Tagger" role to modify
	// - .get permission on test0 is "Reader" (allow all authenticated users)
	// - .set permission on test0/pub/tags is "Tagger" (allow Taggers only)
	// - test0-level roles: max has "Admin" and "Reader"
	// - test0/pub/tags level roles: max has "Tagger"

	_, err := CmdSet(mustK(t, "test0/pub/key"), map[string]string{}, []byte("...")).execUnauthorised()
	require.NoError(t, err, "setup: failed to set test0/pub/key")

	_, err = CmdSet(mustK(t, "test0/pub/tags/Robot"), map[string]string{}, []byte("...")).execUnauthorised()
	require.NoError(t, err, "setup: failed to set test0/pub/tags/Robot")

	_, err = CmdSet(mustK(t, "test0/.get"), map[string]string{}, []byte("Reader")).execUnauthorised()
	require.NoError(t, err, "setup: failed to set test0/.get permission")

	_, err = CmdSet(mustK(t, "test0/pub/tags/.set"), map[string]string{}, []byte("Tagger")).execUnauthorised()
	require.NoError(t, err, "setup: failed to set test0/pub/tags/.set permission")

	_, err = CmdSet(mustK(t, "test0/.roles/max"), map[string]string{}, []byte("Admin\nReader")).execUnauthorised()
	require.NoError(t, err, "setup: failed to set test0-level role for max")

	_, err = CmdSet(mustK(t, "test0/pub/tags/.roles/max"), map[string]string{}, []byte("Tagger")).execUnauthorised()
	require.NoError(t, err, "setup: failed to set test0/pub/tags role for max")
}

func TestAuthDotOpAuthorization(t *testing.T) {
	setup(t)

	// max has "Tagger" role at test0/pub/tags, so should be able to set tags
	require.True(t, authDotOp("max", CmdSet(mustK(t, "test0/pub/tags/Robot"), map[string]string{}, []byte{})),
		"max should be authorized to set test0/pub/tags/Robot with Tagger role")

	// max should not be able to delete (requires different role)
	require.False(t, authDotOp("max", CmdDel(mustK(t, "test0/pub/tags/Robot"))),
		"max should not be authorized to delete test0/pub/tags/Robot")

	// max should be able to get test0/token (inherits permissions from test0)
	require.True(t, authDotOp("max", CmdGet(mustK(t, "test0/token"))),
		"max should be authorized to get test0/token with inherited permissions")

	// max should not be able to delete test0/pub/key (not authorized at that level)
	require.False(t, authDotOp("max", CmdDel(mustK(t, "test0/pub/key"))),
		"max should not be authorized to delete test0/pub/key")
}

func TestGetRolesReturnsAllApplicableRoles(t *testing.T) {
	setup(t)

	roles := getRoles("max", mustK(t, "test0/pub/tags/Robot"))

	// Verify all inherited roles are present
	require.True(t, slices.Contains(roles, "Reader"),
		"roles should include the 'Reader' role at test0 level")

	require.True(t, slices.Contains(roles, "Admin"),
		"roles should include 'Admin' role at test0 level")

	require.True(t, slices.Contains(roles, "Tagger"),
		"roles should include 'Tagger' role at test0/pub/tags level")

	require.True(t, slices.Contains(roles, "max"),
		"roles should include user-specific role 'max'")

	require.True(t, slices.Contains(roles, "*"),
		"roles should include wildcard '*' for all-users")
}

func TestAuthDotOpBlankLinesNeverMatch(t *testing.T) {
	cases := []struct {
		name      string
		roleFile  string
		opFile    string
		wantGrant bool
	}{
		{"both end with newline, no shared role", "Admin\n", "Reader\n", false},
		{"blank line inside both, no shared role", "Admin\n\nStaff", "Reader\n\nGuest", false},
		{"whitespace-only lines in both, no shared role", "Admin\n  \n", "Reader\n \t\n", false},
		{"both end with CRLF, no shared role", "Admin\r\n", "Reader\r\n", false},
		{"shared role with trailing newlines still grants", "Admin\nReader\n", "Reader\n", true},
		{"CRLF role file matches LF permission file", "Admin\r\nReader\r\n", "Reader\n", true},
		{"LF role file matches CRLF permission file", "Admin\nReader\n", "Reader\r\n", true},
		{"CRLF in both files with a shared role", "Admin\r\nReader\r\n", "Staff\r\nReader\r\n", true},
		{"lone carriage return lines never match", "Admin\r\n\r\n", "Reader\r\n\r\n", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			originalDbpath := dbpath
			dbpath = dir
			t.Cleanup(func() { dbpath = originalDbpath })

			_, err := CmdSet(mustK(t, "owner/.roles/max"), map[string]string{}, []byte(tc.roleFile)).execUnauthorised()
			require.NoError(t, err)
			_, err = CmdSet(mustK(t, "owner/.get"), map[string]string{}, []byte(tc.opFile)).execUnauthorised()
			require.NoError(t, err)

			got := authDotOp("max", CmdGet(mustK(t, "owner/doc")))
			require.Equal(t, tc.wantGrant, got)
		})
	}
}
