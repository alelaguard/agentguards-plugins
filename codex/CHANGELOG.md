# Changelog

## 0.2.31

- Commands that mention our own web address are no longer blocked by mistake. The address contains the name of the plugin's private folder, so a harmless command that opened our site could be refused with a message about withheld downloads. The folder itself is protected exactly as before.

## 0.2.30

- With command checks off, or protection paused, an approval remembered earlier in the session no longer answers Codex's permission prompt.
- When your free checks are used up and you chose to keep working without protection, commands are no longer judged by an approval you gave earlier in the session. Codex's own prompt applies.

## 0.2.29

- File edits are no longer checked as shell commands. Codex sends an `apply_patch` edit in the same field as a shell command, so a documentation change that mentioned a word like "shutdown" was blocked as a destructive command. Edits now go to the code and secret scan instead; shell commands are checked exactly as before.
- The code scan now finds `apply_patch` edits. It looked for the patch in the wrong field and skipped them.

## 0.2.28

**Security fix: update recommended.**

- Downloaded files are checked more reliably. A file saved with the website's own date (`wget`, `curl -R`) was skipped as old; it is now checked. So are downloads made inside `( … )`, `if`/`for`/`while`, after `cd dir &&`, across lines split with `\`, or into a name held in a variable.
- Your own files are safe. For `>> file`, `tee -a`, `Add-Content` and `Out-File -Append`, only what the command added is checked, and only that is removed; before, a flagged addition replaced the whole file. A file is changed only when AgentGuards is sure the command wrote it and has kept the original in `~/.agentguards/quarantine/`; otherwise it is left as it is and Codex is told not to read it.
- Found while fixing the same class of issue in the Claude Code plugin, reported by [kta1kri](https://github.com/kta1kri).
