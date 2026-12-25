# AgentGuards for Cursor (Grok Build)

Security checks for the agent in Cursor, which was renamed Grok Build on 30 November 2026. The
plugin's hooks run on their own; there is nothing for you or the agent to call.

| When the agent is about to… | AgentGuards |
|---|---|
| Act on your prompt | Checks it, and blocks a detected jailbreak or prompt-injection attempt |
| Run a shell command | Lets it through, blocks it, or asks you first |
| Fetch a URL with `curl`, `wget` or an MCP fetch tool | Checks the URL first, and blocks one that carries a secret or breaks your policy |
| Read an image or PDF | Scans it first, and blocks it if hidden instructions are found |

| After the agent has… | AgentGuards |
|---|---|
| Fetched a page through an MCP tool | Replaces a flagged result, or removes the hidden instructions from it |
| Printed a page with `curl` | **Warns the agent only.** Cursor does not let a plugin remove this output |
| Downloaded a file with a command | Scans it, and swaps a flagged file for a cleaned copy or a notice |
| Written a file | Scans it for secrets and known-vulnerable patterns, if code scan is on for your account |

A command AgentGuards lets through still follows your own approval settings: it never approves
anything on your behalf. The checks are best effort and can miss things.

## What Cursor does not let it do

- **The built-in web fetch and web search are not checked in the desktop app** (seen in 3.36.4): Cursor
  does not tell plugins about them. In `cursor-agent` the address is checked first, and a flagged page
  gives the agent a warning.
- **Run Everything mode** (`--force` on the command line) skips every question, including "AgentGuards
  asks you first": the command runs, and AgentGuards takes that as your yes for the same program in the
  rest of that conversation. A command AgentGuards blocks stays blocked.
- **Script mode** (`cursor-agent -p "..."`) does not send the prompt to plugins, so it is not checked.
  Commands, URLs and files still are.
- **The terminal app `grok`** uses a different plugin format and is not covered. Cursor may switch
  `cursor-agent` to `grok` by itself; after that, this plugin protects the desktop app only.

## Requirements

- macOS or Linux, with Python 3.9 or later. **On Windows the plugin checks nothing yet**, and
  tells you so with each prompt.
- An AgentGuards key. [Create a free account](https://agentguards.co/sign-up).

## Install from a copy of this repository

```
git clone https://github.com/alelaguard/agentguards-plugins.git
mkdir -p ~/.cursor/plugins/local
cp -R agentguards-plugins/cursor ~/.cursor/plugins/local/agentguards
```

Then run **Developer: Reload Window** and ask the agent to "set up AgentGuards". On an Enterprise
plan an admin has to allow local plugin imports first. On Teams and Enterprise plans an admin can
instead add this repository as a team marketplace and make the plugin required for everyone.

**Also use Claude Code with `agentguards-claude`?** Cursor loads Claude Code plugins too, so each
prompt is checked, and counted, twice. To avoid that, turn off **Settings → Agents → Third-Party
Imports → Include Third-Party Plugins, Skills, and Other Configs**. That setting covers everything
Cursor imports from other tools.

## Settings

| Variable | Default | Purpose |
|---|---|---|
| `AGENTGUARDS_API_KEY` | the key in `~/.agentguards/credentials.json` | Your `ag_` key |
| `AGENTGUARDS_URL` | `https://prod.agentguards.co` | Service address |
| `AGENTGUARDS_FAIL_OPEN` | `false` | Prompts and commands are blocked while the service can't be reached. `true` lets them through |

## What is sent

Prompts, shell commands, URLs, fetched web content, images and PDFs the agent opens, and files it
downloads or writes go to the AgentGuards API to be checked. See the
[privacy policy](https://agentguards.co/privacy).

## Licence

[FSL-1.1-MIT](./LICENSE).
