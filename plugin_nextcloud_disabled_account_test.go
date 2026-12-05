package id1

// A disabled Nextcloud account refuses its login. That refusal says nothing
// about the account's password, so it must not start the password block, and
// id1 must not spend a failed login finding it out.

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// disablingNextcloud answers the account read with `enabled` and refuses every
// login with HTTP 401. A login turns `enabled` off when disableOnLogin is set,
// which is a disable landing while a mint is in flight.
func disablingNextcloud(t *testing.T, enabled bool, disableOnLogin bool) (client *NextcloudClient, logins *int32) {
	t.Helper()
	var accountEnabled atomic.Bool
	accountEnabled.Store(enabled)
	logins = new(int32)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/cloud/users/") {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"ocs":{"meta":{"statuscode":200,"status":"ok"},"data":{"enabled":%t}}}`, accountEnabled.Load())
			return
		}
		atomic.AddInt32(logins, 1)
		if disableOnLogin {
			accountEnabled.Store(false)
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(srv.Close)
	return &NextcloudClient{URL: srv.URL, Username: ncProvisionerTestUser, Password: "secret"}, logins
}

func TestHandleNcToken_ADisabledAccountIsNeitherLoggedInAsNorBlocked(t *testing.T) {
	cases := []struct {
		name           string
		enabled        bool
		disableOnLogin bool
		wantLogins     int32
	}{
		{name: "disabled before the mint", enabled: false, wantLogins: 0},
		{name: "disabled while the mint is in flight", enabled: true, disableOnLogin: true, wantLogins: 1},
	}
	require.Len(t, cases, 2)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client, logins := disablingNextcloud(t, tc.enabled, tc.disableOnLogin)
			handler := HandleNcToken(client, []byte("test-key"), "internal-secret", 2*time.Second)

			req := httptest.NewRequest("GET", "/internal/nc-token?orcid=0000-0000-0000-0108", nil)
			req.Header.Set("X-ID1-Internal-Secret", "internal-secret")
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)

			require.Equal(t, http.StatusConflict, rr.Code)
			assert.JSONEq(t, `{"error":"nextcloud_account_disabled"}`, rr.Body.String())
			assert.Equal(t, tc.wantLogins, atomic.LoadInt32(logins))
			assert.False(t, client.passwordBlocked("0000-0000-0000-0108"),
				"a disabled account must not be blocked: it may be restored within the cooldown")
		})
	}
}
