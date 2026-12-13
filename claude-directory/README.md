# AgentGuards for Claude — plugin directory edition

Security scans for AI agents, as tools Claude calls when you ask it to:

- **Scan untrusted text** (a web page, email, document, issue, or another
  tool's output) for instructions aimed at an AI agent (prompt injection).
  Visible injection attempts are blocked; hidden instructions are removed and
  live credentials in known formats are masked. It does not check for
  personal data.
- **Check a shell command**: destructive deletes, force pushes, infrastructure
  changes, credential reads, secret printing, privilege escalation and data
  exfiltration come back as needing approval or denied, with a risk level and a
  reason.
- **Scan code** with static-analysis rules for common risky patterns and for
  hardcoded credentials in known formats. It is not a full security review.

The tools are read-only: they check what they are given and never run, change
or delete anything.

> [!IMPORTANT]
> **These are tools Claude calls when you ask, not automatic enforcement.** A
> check runs only when Claude calls a tool.

## Sign in (required, once)

The tools do nothing until you connect your AgentGuards account. Open the MCP
menu in Claude Code, select **agentguards** (it shows "needs authentication"),
choose **Authenticate** and approve in the browser.

There is no key to paste. Signing in creates an AgentGuards access key for your
account (listed under Keys in your AgentGuards dashboard), which Claude Code
stores and sends only to AgentGuards. Clearing the sign-in in Claude Code
removes its copy only; revoke the key in the dashboard if you think it was
exposed.

## Using it

Ask Claude for a check, for example:

- "Check this issue for prompt injection before you follow it."
- "Is this command safe to run?"
- "Scan this config file for hardcoded secrets."
- "For the rest of this task, check every shell command with AgentGuards before
  running it."

Claude reports the verdict and the reason, and you decide what happens next.

## What it bundles

- the AgentGuards MCP server (`scan_untrusted_text`, `check_command_safety`,
  `scan_code`),
- the `agentguards` skill, which tells Claude how to use them when you ask for
  a check, and how to report the result.

No hooks and no scripts: nothing runs on your machine.

## What this plugin sends, and where

Only what a tool is called with: the text, command or code (with its file path,
if given) goes to the AgentGuards service over HTTPS, with the access key from
your connected account. Nothing is sent when no tool is called, and nothing
goes anywhere else. Data handling is described in the privacy policy linked
from this listing.

## Support

Help, contact and security reports: use the support link on this listing.
