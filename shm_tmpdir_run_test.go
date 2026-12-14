// apps/id1/shm_tmpdir_run_test.go
//
// group: test-tooling
// tags: tmpdir, nfs, shared-memory, pixi, testing
// summary: Tests that id1's Go test tasks run under a shared-memory TMPDIR that the wrapper script removes, so t.TempDir never lands on a network mount.
//
//

package id1

import (
	"bufio"
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const shmWrapper = "scripts/shm_tmpdir_run.sh"

// runShmWrapper runs the wrapper over args with the shared-memory root set to root,
// returning stdout and the wrapper's exit status.
func runShmWrapper(t *testing.T, root string, args ...string) (string, int) {
	t.Helper()
	cmd := exec.Command("bash", append([]string{shmWrapper}, args...)...)
	cmd.Env = append(os.Environ(), "CURATORIUM_SHM_ROOT="+root)
	var out bytes.Buffer
	cmd.Stdout = &out
	err := cmd.Run()
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return out.String(), exitErr.ExitCode()
	}
	require.NoError(t, err)
	return out.String(), 0
}

// The wrapped command sees a TMPDIR inside the shared-memory root, and the directory
// is gone once the command has ended, whatever was written into it.
func TestShmWrapperGivesTheCommandATmpdirUnderTheRootAndRemovesIt(t *testing.T) {
	root := t.TempDir()
	out, code := runShmWrapper(t, root, "sh", "-c", `echo "$TMPDIR"; mkdir "$TMPDIR/sub"; echo x > "$TMPDIR/sub/f"`)
	require.Equal(t, 0, code)
	tmp := strings.TrimSpace(out)
	require.True(t, strings.HasPrefix(tmp, root+string(os.PathSeparator)), "TMPDIR %q is not under %q", tmp, root)
	_, err := os.Stat(tmp)
	assert.True(t, os.IsNotExist(err), "run directory %q survived the command", tmp)
}

// The wrapper's exit status is the command's own, and the directory is removed on failure too.
func TestShmWrapperPassesTheCommandExitStatusThrough(t *testing.T) {
	root := t.TempDir()
	out, code := runShmWrapper(t, root, "sh", "-c", `echo "$TMPDIR"; exit 7`)
	assert.Equal(t, 7, code)
	_, err := os.Stat(strings.TrimSpace(out))
	assert.True(t, os.IsNotExist(err))
}

// A root that cannot be used halts the run: running on the ambient network TMPDIR would
// bring back the failure the wrapper exists to prevent.
func TestShmWrapperHaltsWhenTheRootIsUnusable(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "absent")
	out, code := runShmWrapper(t, missing, "sh", "-c", "echo ran")
	assert.Equal(t, 69, code)
	assert.NotContains(t, out, "ran")
}

func TestShmWrapperNeedsACommand(t *testing.T) {
	_, code := runShmWrapper(t, t.TempDir())
	assert.Equal(t, 64, code)
}

// Every `go test` in a task of pixi.toml runs under the wrapper, so no declared test or
// live task puts t.TempDir on the network-mounted TMPDIR. A task added later without it
// fails here.
func TestEveryGoTestPixiTaskRunsUnderTheShmWrapper(t *testing.T) {
	f, err := os.Open("pixi.toml")
	require.NoError(t, err)
	defer f.Close()

	goTest := regexp.MustCompile(`go test `)
	wrapped := regexp.MustCompile(regexp.QuoteMeta(shmWrapper) + ` go test `)
	found := 0
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 1<<20), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		found += len(goTest.FindAllString(line, -1))
		assert.Equal(t, len(goTest.FindAllString(line, -1)), len(wrapped.FindAllString(line, -1)),
			"a go test invocation runs outside %s: %.80s", shmWrapper, line)
	}
	require.NoError(t, sc.Err())
	assert.GreaterOrEqual(t, found, 8, "canary: pixi.toml declares at least eight go test invocations")
}
