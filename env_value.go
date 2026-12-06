// apps/id1/env_value.go
//
// group: config
// tags: environment, configuration
// summary: Environment reads in which a blank value counts as unset, and the .env file load.
//
// A setting that is empty or only whitespace counts as unset: its reader takes the
// default, or halts when the setting is required. Any other value is used unmodified.
//

package id1

import (
	"os"
	"strings"
)

// unlessBlank returns value, or "" when it is empty or only whitespace.
func unlessBlank(value string) string {
	if strings.TrimSpace(value) == "" {
		return ""
	}
	return value
}

// EnvUnlessBlank reads the environment variable name, "" when it is absent or blank.
func EnvUnlessBlank(name string) string { return unlessBlank(os.Getenv(name)) }

// blankAsUnset wraps an injected environment lookup so that a blank value reads as "".
func blankAsUnset(getenv func(string) string) func(string) string {
	return func(name string) string { return unlessBlank(getenv(name)) }
}

// ApplyDotEnv puts the variables of a parsed .env file into the process
// environment. A variable the process environment holds with a non-blank value
// keeps it; an absent or blank one takes the file's value.
func ApplyDotEnv(values map[string]string) {
	for name, value := range values {
		if EnvUnlessBlank(name) == "" {
			// A name the system cannot hold is skipped, as godotenv.Load skips it.
			_ = os.Setenv(name, value)
		}
	}
}
