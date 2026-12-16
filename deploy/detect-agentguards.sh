#!/bin/sh
# Is the AgentGuards company install working on this computer? (macOS and Linux)
#
# Jamf: add this as an Extension Attribute (data type String, input type Script).
# It reports one of:
#   <result>Installed</result>
#   <result>Not installed</result>
#   <result>Problem: ...</result>   (the first problem `doctor --managed` found)
# Anything else: exit status 0 = installed and working, 1 = not (details printed).
#
# It runs the installed program's `doctor --managed --offline`, which checks the files,
# their permissions and the agent registrations without contacting the server, so it is
# safe to run at every inventory. For a live test of the laptop's key, run
#   sudo <company folder>/agentguards doctor --managed
set -u

case "$(uname -s)" in
  Darwin) dir="/Library/Application Support/AgentGuards" ;;
  *) dir="/opt/agentguards" ;;
esac
bin="$dir/agentguards"

if [ ! -x "$bin" ] || [ ! -f "$dir/config.json" ]; then
  echo "<result>Not installed</result>"
  exit 1
fi

if out="$("$bin" doctor --managed --offline 2>&1)"; then
  echo "<result>Installed</result>"
  exit 0
fi
problem="$(printf '%s\n' "$out" | grep -m1 '✗' | sed 's/^✗ *//')"
[ -n "$problem" ] || problem="doctor --managed failed"
echo "<result>Problem: $problem</result>"
printf '%s\n' "$out" >&2
exit 1
