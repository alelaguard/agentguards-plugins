---
name: status
description: Report AgentGuards guardrail status in Cursor (Grok Build). Use when the user asks whether AgentGuards is active, healthy or correctly configured.
---

# AgentGuards status

Run the checks yourself. Never print the API key.

1. **Where the key comes from.** The hooks use `AGENTGUARDS_API_KEY`, else
   `~/.agentguards/credentials.json`:
   ```bash
   [ -n "$AGENTGUARDS_API_KEY" ] && echo "environment: set"
   [ -s ~/.agentguards/credentials.json ] && echo "credentials file: present"
   command -v python3 || echo "python3 is missing: nothing is checked"
   ```

2. **Whether the service is up and accepts the key:**
   ```bash
   url="${AGENTGUARDS_URL:-https://prod.agentguards.co}"
   curl -s -o /dev/null -w '%{http_code}\n' "$url/health"
   key="${AGENTGUARDS_API_KEY:-$(python3 -I -c "import json,os;print(json.load(open(os.path.expanduser('~/.agentguards/credentials.json')))['api_key'])" 2>/dev/null)}"
   printf 'X-API-Key: %s\n' "$key" | curl -s -o /dev/null -w '%{http_code}\n' \
     "$url/v1/guardrails/evaluate-input" -H @- \
     -H 'Content-Type: application/json' -d '{"text":"status check"}'
   ```
   `200` twice means it works. `401` on the second means the key is wrong or was revoked. A
   connection failure means prompts and commands are blocked until the service is back,
   unless `AGENTGUARDS_FAIL_OPEN=true`.

3. **Whether the hooks run:** the user can see them, with any errors, on the Hooks tab of
   **Customize** and in the **Hooks** output channel.

Report the key's source, both status codes and what the hooks cover (the `guardrails` skill
lists it). Say nothing the checks did not show. If the key is missing or rejected, use the
`setup` skill.
