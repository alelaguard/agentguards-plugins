#!/usr/bin/env bash
# Dispatches one hook event to the right runtime for this machine.
#
# This exists to keep hooks.json's `command` short. Claude Code prints the whole
# command in brackets ahead of a hook's message, so a 561-character inline shell
# one-liner meant a blocked prompt rendered as a wall of shell before the user
# reached "Prompt blocked":
#
#   A hook blocked your prompt
#   [if [ "$OS" = "Windows_NT" ]; then PS=powershell; command -v powershell …
#    elif command -v python3 …]: 🛡️ [AgentGuards] Prompt blocked Decision: block …
#
# The logic is unchanged; it just lives in a file now, so the bracket reads
# [.../scripts/run-hook.sh UserPromptSubmit] and the message is legible.
#
# Argument: the event name, passed straight through to the hook.
set -u

event="${1:-}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Sets $py to the Python that runs the hooks, "" if there is none: the installer's own copy
# (for a Mac without Python), else python3. On a Mac without Apple's developer tools
# /usr/bin/python3 only opens a window that offers them, so there it doesn't count.
find_python() {
  py="${HOME:-}/.agentguards/python/bin/python3"
  if [ -x "$py" ]; then return; fi
  py="$(command -v python3 2>/dev/null)"
  case "${OSTYPE:-}:$py" in
    darwin*:/usr/bin/python3) /usr/bin/xcode-select -p >/dev/null 2>&1 || py="" ;;
  esac
}

# LLM usage reports (agentguards_usage.py) — opt-in, Linux/macOS only for now.
#   They must cost nothing while tracking is off. The marker file exists only while
#   the dashboard has it on. Without it, UsageTick (after EVERY tool call) ends here
#   before any interpreter starts, and a turn end starts Python only when the cached
#   "is it on?" answer is over an hour old. Windows (PowerShell hook) has no usage
#   reports yet, so these events end here there too.
case "$event" in
  Stop|SubagentStop|UsageTick)
    if [ "${OS:-}" = "Windows_NT" ]; then exit 0; fi
    if [ ! -f "${HOME}/.claude/agentguards_usage_on" ]; then
      [ "$event" = "UsageTick" ] && exit 0
      cfg="${HOME}/.claude/agentguards_usage_config.json"
      if [ -f "$cfg" ] && [ -n "$(find "$cfg" -mmin -60 2>/dev/null)" ]; then exit 0; fi
    fi
    find_python
    [ -n "$py" ] || exit 0
    ;;
esac

if [ "${OS:-}" = "Windows_NT" ]; then
  ps=powershell
  command -v powershell >/dev/null 2>&1 || ps=pwsh
  "$ps" -NoProfile -ExecutionPolicy Bypass -File "$here/agentguards_hook.ps1" "$event"
  exit $?
fi

find_python
if [ -n "$py" ]; then
  "$py" "$here/agentguards_hook.py" "$event"
  exit $?
fi

# No Python and not Windows: the guardrails cannot run. Warn with the user's prompt, where
# stdout reaches the model. Say nothing for a tool call: a PreToolUse "allow" would skip
# Claude Code's own permission prompt and approve every command and file read, which is
# less safe than having no plugin (reported by kta1kri, 2026-12-23).
case "$event" in
  UserPromptSubmit)
    # stdout is added to the model's context, so Claude can pass this on.
    echo "AgentGuards: Python is not installed - guardrails are OFF for this message. Install it from https://www.python.org/downloads/ then fully quit and reopen Claude. Tell the user this: they are not protected."
    ;;
  *)
    # PreToolUse: no decision, so Claude Code's own permission rules apply.
    # PostToolUse and anything else: no channel to say anything on.
    ;;
esac
exit 0
