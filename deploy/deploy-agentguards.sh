#!/bin/sh
# AgentGuards company install for macOS and Linux, for IT tools that run a script as
# root: a Jamf policy, Ansible, Chef, Puppet, or a plain loop over ssh.
#
#   sudo AGENTGUARDS_INSTALL_KEY=agi_... sh deploy-agentguards.sh
#   sudo sh deploy-agentguards.sh --install-key agi_... [--agents claude-code,codex]
#
# Jamf: add this as a script, then in the policy set
#   Parameter 4 = the install key (agi_..., from the dashboard's Laptops page)
#   Parameter 5 = extra options for `install --managed` (optional, e.g. --agents codex)
#
# It downloads the `agentguards` program for this computer from the GitHub release,
# refuses it unless its SHA-256 matches the release's SHA256SUMS, and runs
# `agentguards install --managed`. That enrolls the laptop (it gets its own key; the
# install key is never saved), copies the program and the hook scripts into the
# company folder, and registers them as managed hooks with Claude Code and Codex.
# Nothing is left behind in temporary folders.
#
# AGENTGUARDS_CLI_VERSION=0.4.3 pins a release; the default is the latest.
# Exit status: 0 = installed; anything else = not installed (the output says why).
#
# Check a laptop with detect-agentguards.sh. Remove it with:
#   macOS: sudo "/Library/Application Support/AgentGuards/agentguards" uninstall --managed
#   Linux: sudo /opt/agentguards/agentguards uninstall --managed
#
# AGENTGUARDS_DOWNLOAD_BASE overrides where the program comes from (used by tests).
set -eu

REPO="alelaguard/agentguards-plugins"

fail() { printf 'AgentGuards deploy: %s\n' "$1" >&2; exit 1; }

# Jamf calls a script with: mount point, computer name, user name, then parameters 4-11.
# Anything that starts with an option is a normal command line instead.
if [ $# -ge 3 ] && [ "${1#-}" = "$1" ]; then
  jamf_key="${4:-}"
  jamf_extra="${5:-}"
  set --
  if [ -n "$jamf_extra" ]; then
    set -f  # split the options on spaces, but never expand * or ? in them
    # shellcheck disable=SC2086
    set -- $jamf_extra
    set +f
  fi
  if [ -n "$jamf_key" ]; then
    AGENTGUARDS_INSTALL_KEY="$jamf_key"
  fi
fi
# The install key goes to the program in the environment, not on its command line,
# where any user on the computer could read it in the process list.
if [ -n "${AGENTGUARDS_INSTALL_KEY:-}" ]; then
  export AGENTGUARDS_INSTALL_KEY
fi

[ "$(id -u)" = 0 ] || fail "run this as root (sudo, or your IT tool's root context)"

case "$(uname -s)" in
  Linux) os=linux ;;
  Darwin) os=darwin ;;
  *) fail "unsupported system $(uname -s). On Windows, use deploy-agentguards.ps1" ;;
esac
case "$(uname -m)" in
  x86_64 | amd64) arch=amd64 ;;
  arm64 | aarch64) arch=arm64 ;;
  *) fail "unsupported CPU $(uname -m)" ;;
esac
asset="agentguards_${os}_${arch}"

if [ -n "${AGENTGUARDS_DOWNLOAD_BASE:-}" ]; then
  BASE="$AGENTGUARDS_DOWNLOAD_BASE"
elif [ -n "${AGENTGUARDS_CLI_VERSION:-}" ]; then
  BASE="https://github.com/$REPO/releases/download/cli-v${AGENTGUARDS_CLI_VERSION#v}"
else
  BASE="https://github.com/$REPO/releases/latest/download"
fi

if command -v curl >/dev/null 2>&1; then
  fetch() { curl -fsSL --retry 2 -o "$2" "$1"; }
elif command -v wget >/dev/null 2>&1; then
  fetch() { wget -q -O "$2" "$1"; }
else
  fail "needs curl or wget"
fi

if command -v sha256sum >/dev/null 2>&1; then
  sha256() { sha256sum "$1" | cut -d' ' -f1; }
elif command -v shasum >/dev/null 2>&1; then
  sha256() { shasum -a 256 "$1" | cut -d' ' -f1; }
else
  fail "needs sha256sum or shasum to verify the download"
fi

# mktemp -d makes a folder only root can open, so nobody can swap the program
# between the checksum test and running it.
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT INT TERM

echo "Downloading the AgentGuards installer for $os/$arch from $BASE ..."
fetch "$BASE/$asset" "$tmp/$asset" || fail "download failed: $BASE/$asset"
fetch "$BASE/SHA256SUMS" "$tmp/SHA256SUMS" || fail "download failed: $BASE/SHA256SUMS"

expected="$(awk -v f="$asset" '$2 == f || $2 == "*"f {print $1}' "$tmp/SHA256SUMS")"
[ -n "$expected" ] || fail "no checksum for $asset in SHA256SUMS"
actual="$(sha256 "$tmp/$asset")"
[ "$expected" = "$actual" ] || fail "checksum mismatch for $asset — refusing to run it"
chmod 755 "$tmp/$asset"

status=0
"$tmp/$asset" install --managed "$@" </dev/null || status=$?
exit "$status"
