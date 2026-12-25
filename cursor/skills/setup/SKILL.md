---
name: setup
description: Set up AgentGuards in Cursor (Grok Build). Use when the user asks to configure AgentGuards, set their API key, or turn its guardrails on.
---

# AgentGuards setup

The hooks are already installed. They only need the user's API key, which they read from the
`AGENTGUARDS_API_KEY` environment variable or `~/.agentguards/credentials.json`. Prefer the
file: an app opened from the dock or a launcher does not read a shell profile.

Never ask the user to paste the key into the chat, and never print it.

1. **See whether a key is already there**, without showing it:
   ```bash
   [ -n "$AGENTGUARDS_API_KEY" ] && echo "environment: set"
   [ -s ~/.agentguards/credentials.json ] && echo "credentials file: present"
   ```
   If one is, use the `status` skill to test it.

2. **If the AgentGuards command-line tool is installed**
   (`ls ~/.agentguards/bin/agentguards`), ask the user to run this in a terminal. It signs
   them in through the browser and saves the key:
   ```bash
   ~/.agentguards/bin/agentguards login
   ```

3. **Otherwise** ask the user to create a key at https://agentguards.co/dashboard/keys (an
   account is free) and run this in their own terminal. It asks for the key without showing
   it:
   ```bash
   mkdir -p ~/.agentguards && (umask 077; printf 'AgentGuards key: '; stty -echo; read -r K; stty echo; echo; printf '{"api_key":"%s"}\n' "$K" > ~/.agentguards/credentials.json)
   ```

4. Use the `status` skill to confirm it works. No restart is needed: the key is read each
   time a hook runs. (After changing an environment variable, restart the app.)

On Windows this plugin does not check anything yet; say so plainly.
