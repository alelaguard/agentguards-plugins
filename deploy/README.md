# Roll AgentGuards out to every laptop

These scripts let IT put AgentGuards on every developer laptop with the tools it
already uses. Each laptop gets **managed hooks** in Claude Code and Codex. These are
hooks a developer can't turn off in their own settings, and each laptop gets its own
key.

| File | Use it as |
|---|---|
| `deploy-agentguards.ps1` | Windows: Intune Win32 app or platform script, SCCM, GPO startup script |
| `detect-agentguards.ps1` | Windows: Intune custom detection script |
| `deploy-agentguards.sh` | macOS / Linux: Jamf policy script, Ansible, Chef, Puppet, any root script |
| `detect-agentguards.sh` | macOS / Linux: Jamf Extension Attribute, or any health check |

Every CLI release attaches these files, and its `SHA256SUMS` lists them.

## Before you start

1. You need a **Team** plan. Each laptop uses one seat.
2. On the AgentGuards dashboard, open **Laptops** and create an **install key**
   (`agi_…`). An install key can only enroll laptops. It can't run checks, and
   revoking it doesn't affect laptops that are already enrolled. Revoke it once the
   rollout is done.
3. Claude Code and/or Codex should already be on the laptops. On Windows, Claude Code
   also needs Git for Windows, which it requires anyway.

## What a run does

The deploy script downloads the `agentguards` program for the laptop and checks it
against the release's `SHA256SUMS`, refusing it if they don't match. It then runs
`agentguards install --managed`, which:

- enrolls the laptop with the install key, so the laptop gets its own `ag_` key,
  named `laptop: <computer name>`. The install key is never saved on the laptop.
  Running it again on the same laptop keeps that laptop's key instead of using a
  second seat;
- copies the hook scripts and the program into a folder that only administrators can
  change: `C:\Program Files\AgentGuards`, `/Library/Application Support/AgentGuards`
  (macOS) or `/opt/agentguards` (Linux);
- registers the hooks: Claude Code through its own file in `managed-settings.d/`,
  Codex by adding entries to the system `hooks.json`. Your company's existing managed
  settings and hooks are kept.

The laptop shows up on the dashboard's Laptops page. If a developer also installed
the AgentGuards plugin themselves, their copy steps aside, so nothing is checked
twice.

## Windows: Intune

1. Package the folder holding `deploy-agentguards.ps1` with the Microsoft Win32
   Content Prep Tool (`IntuneWinAppUtil.exe`), and add it as a **Windows app (Win32)**.
2. **Install command:**
   `powershell.exe -NoProfile -ExecutionPolicy Bypass -File deploy-agentguards.ps1 -InstallKey agi_…`
3. **Uninstall command:**
   `"C:\Program Files\AgentGuards\agentguards.exe" uninstall --managed`
4. **Install behavior:** System.
5. **Detection rules:** use a custom detection script, upload
   `detect-agentguards.ps1`, and set "Run script as 32-bit process" to **No**.
6. Assign it to your developers' device group.

Intune shows the install key in the app's install command. That's acceptable
because the key can only enroll laptops. Revoke it on the Laptops page when the
rollout is done, and create a new one for laptops added later.

## macOS: Jamf Pro

1. **Settings → Scripts → New:** paste `deploy-agentguards.sh`. Label
   parameter 4 "Install key" and parameter 5 "Extra options".
2. **Policy:** add the script, then set parameter 4 to `agi_…`. Leave parameter 5
   empty, or use it to choose agents, e.g. `--agents claude-code`. Trigger it on
   recurring check-in, once per computer.
3. **Settings → Extension Attributes → New:** data type String, input type Script,
   paste `detect-agentguards.sh`. Inventory then shows `Installed`, `Not installed`
   or `Problem: …` for each Mac. You can build a smart group on it to re-run the
   policy where it isn't `Installed`.
4. **Uninstall policy:** under Files and Processes, execute the command
   `"/Library/Application Support/AgentGuards/agentguards" uninstall --managed`


## Linux, Ansible, or anything that runs a script as root

```sh
sudo AGENTGUARDS_INSTALL_KEY=agi_… sh deploy-agentguards.sh
sudo sh detect-agentguards.sh        # exit 0 = installed and working
sudo /opt/agentguards/agentguards uninstall --managed
```

Passing the key in the environment keeps it out of the process list.

## Options

| Option | Windows | macOS / Linux |
|---|---|---|
| Choose agents | `-Agents claude-code` | `--agents claude-code` (Jamf: parameter 5) |
| Block every non-company hook in those agents | `-OnlyManagedHooks` | `--only-managed-hooks` |
| Pin a release instead of the latest | `-Version 0.4.3` | `AGENTGUARDS_CLI_VERSION=0.4.3` |

Both scripts exit with 0 when the laptop is protected and with another code when it
isn't, and they print the reason.

## Checking one laptop by hand

```sh
sudo /opt/agentguards/agentguards doctor --managed      # also tests the key with the server
```

The detect scripts skip the server test (`--offline`), so they're safe to run at every
inventory or detection cycle.

## Limits

- The hooks run as the developer. A developer can read their own laptop's key, and
  someone who controls their own shell environment could still get around the hooks.
  "Managed" means they can't be switched off in the agents' settings. The key belongs
  to that one laptop, and you can revoke it on the Laptops page.
- These scripts cover Claude Code and Codex. Other agents are set up per user.
