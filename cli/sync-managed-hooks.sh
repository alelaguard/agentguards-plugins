#!/bin/sh
# Copies the plugin hook scripts into managedhooks/, which `go:embed` bundles into the
# installer for `agentguards install --managed`. Go can only embed files inside this
# module, so the copies are committed; TestManagedHooksMatchThePlugins fails until this
# is re-run after any hook change.
set -eu
cd "$(dirname "$0")"
for agent in claude codex; do
  mkdir -p "managedhooks/$agent"
  cp "../$agent/hooks/hooks.json" "managedhooks/$agent/hooks.json"
  # Only the hook itself; usage reports (agentguards_usage.py) are not part of a company install.
  for f in run-hook.sh "agentguards_${agent}_hook.py" "agentguards_${agent}_hook.ps1"; do
    [ "$agent" = claude ] && f="$(echo "$f" | sed 's/agentguards_claude_hook/agentguards_hook/')"
    cp "../$agent/scripts/$f" "managedhooks/$agent/$f"
  done
done
echo "managedhooks/ is in sync with claude/ and codex/"
