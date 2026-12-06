// apps/id1/env_value_test.go
//
// group: config
// tags: environment, testing
// summary: Tests for the blank-aware environment reads and the .env file load.
//
//

package id1

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEnvUnlessBlank(t *testing.T) {
	cases := []struct{ name, value, want string }{
		{"empty", "", ""},
		{"whitespace", blankSetting, ""},
		{"padded value kept unmodified", " value ", " value "},
	}
	var names []string
	for _, tc := range cases {
		names = append(names, tc.name)
	}
	requireCaseIDs(t, names, "empty", "whitespace", "padded value kept unmodified")
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("ID1_ENV_VALUE_PROBE", tc.value)
			assert.Equal(t, tc.want, EnvUnlessBlank("ID1_ENV_VALUE_PROBE"))
		})
	}
}

func TestApplyDotEnv(t *testing.T) {
	const name = "ID1_DOTENV_PROBE"
	value := func(s string) *string { return &s }
	cases := []struct {
		name string
		real *string // the process environment's value, nil for absent
		want string
	}{
		{"absent takes the file value", nil, "from-file"},
		{"empty takes the file value", value(""), "from-file"},
		{"whitespace takes the file value", value(blankSetting), "from-file"},
		{"a set value wins over the file", value(" real "), " real "},
	}
	var names []string
	for _, tc := range cases {
		names = append(names, tc.name)
	}
	requireCaseIDs(t, names, "absent takes the file value", "empty takes the file value",
		"whitespace takes the file value", "a set value wins over the file")
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(name, "") // restores the original state after the case
			if tc.real == nil {
				require.NoError(t, os.Unsetenv(name))
			} else {
				require.NoError(t, os.Setenv(name, *tc.real))
			}
			ApplyDotEnv(map[string]string{name: "from-file"})
			assert.Equal(t, tc.want, os.Getenv(name))
		})
	}
}

func TestKubeAPIAddress(t *testing.T) {
	const defaultHost, defaultPort = "kubernetes.default.svc", "443"
	cases := []struct{ name, host, port, wantHost, wantPort string }{
		{"declared pair", "10.43.0.1", "6443", "10.43.0.1", "6443"},
		{"blank host", blankSetting, "6443", defaultHost, defaultPort},
		{"blank port", "10.43.0.1", blankSetting, defaultHost, defaultPort},
	}
	var names []string
	for _, tc := range cases {
		names = append(names, tc.name)
	}
	requireCaseIDs(t, names, "declared pair", "blank host", "blank port")
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("KUBERNETES_SERVICE_HOST", tc.host)
			t.Setenv("KUBERNETES_SERVICE_PORT", tc.port)
			host, port := kubeAPIAddress()
			assert.Equal(t, []string{tc.wantHost, tc.wantPort}, []string{host, port})
		})
	}
}
