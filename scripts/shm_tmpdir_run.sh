#!/usr/bin/env bash
#
# group: test-tooling
# tags: tmpdir, nfs, shared-memory, go-test
# summary: Runs a command with TMPDIR in a per-run shared-memory directory that it removes afterwards.
#
# Usage: scripts/shm_tmpdir_run.sh <command> [args...]
#
# The id1 tests make their scratch directories with t.TempDir, which lives under
# TMPDIR. On a network-mounted TMPDIR (NFS) the cleanup of a directory holding a
# file that was just written fails intermittently with "directory not empty", so
# every id1 test task runs through this script: TMPDIR becomes
# <shm>/<user>/claude/<pid>, local memory, and this script removes that directory
# when the command ends, on success, on failure and on SIGINT or SIGTERM.
#
# <shm> is CURATORIUM_SHM_ROOT when set and not blank, else /dev/shm. There is no
# fallback: a root that is missing or not writable, or a directory on the path that
# is not a real directory owned by the invoking user, halts with 69, because running
# on the ambient TMPDIR would bring back the failure. 64 is a usage error. Otherwise
# the exit status is the command's own. A run killed with SIGKILL never runs the
# trap and leaves its directory in <shm>, which is cleared when the host reboots.
set -u

# The directories made below are ancestors of every test's scratch tree.
umask 022

for _name in CURATORIUM_SHM_ROOT USER; do
    [[ "${!_name-}" == *[![:space:]]* ]] || unset "$_name"
done

if [ "$#" -eq 0 ]; then
    echo "usage: shm_tmpdir_run.sh <command> [args...]" >&2
    exit 64
fi

shm_root="${CURATORIUM_SHM_ROOT:-/dev/shm}"
user_id="${USER:-$(id -un 2>/dev/null)}"

halt() {
    echo "shm_tmpdir_run: $1" >&2
    exit 69
}

# A real directory (never a symlink) that this user owns.
trustworthy() {
    [ -d "$1" ] && [ ! -L "$1" ] && [ -O "$1" ]
}

# A test can leave a directory without write or search permission, which stops rm -rf.
# shellcheck disable=SC2329 # invoked by the EXIT trap below, which shellcheck does not follow
remove_tree() {
    chmod -R u+rwX "$1" 2>/dev/null
    rm -rf "$1"
}

[ -n "$user_id" ] || halt "the invoking user's name cannot be resolved"
[ -d "$shm_root" ] && [ -w "$shm_root" ] || halt "$shm_root is not a writable directory"

user_root="$shm_root/$user_id"
claude_root="$user_root/claude"
mkdir -p "$user_root" 2>/dev/null
trustworthy "$user_root" || halt "$user_root is not a real directory owned by $user_id"
chmod 700 "$user_root" 2>/dev/null
mkdir -p "$claude_root" 2>/dev/null
trustworthy "$claude_root" || halt "$claude_root is not a real directory owned by $user_id"
chmod 700 "$claude_root" 2>/dev/null

run_dir="$claude_root/$$"
if ! { mkdir "$run_dir" 2>/dev/null && trustworthy "$run_dir"; }; then
    halt "cannot make the run directory $run_dir"
fi

trap 'remove_tree "$run_dir"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

TMPDIR="$run_dir" "$@"
exit $?
