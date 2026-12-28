# Changelog

## 0.2.49

- Works on a Mac without Python when AgentGuards was set up with our installer, which brings its own copy. Before, the plugin needed Apple's developer tools there.

## 0.2.48

**Security fix: update recommended.**

- The status check could run a file named `json.py` from the project you have open. It no longer looks in the project folder.
- An image or PDF is now scanned when the command first moves to its folder, as in `cd docs && pdftotext spec.pdf -`. Before, it was not found, so it was opened without a scan. Names built from a variable the command sets are found too.
- The status check no longer puts the API key on a command line, where other accounts on the same computer could see it for a moment.

## 0.2.47

- Commands that mention our own web address are no longer blocked by mistake. The address contains the name of the plugin's private folder, so a harmless command that opened our site could be refused with a message about withheld downloads. The folder itself is protected exactly as before.

## 0.2.46

**Security fix: update recommended.**

- Without an API key, or without Python on macOS and Linux, the plugin answered "allow" for tool calls. Claude Code treats that as an approval, so it skipped its own permission prompt: every command ran without asking and, without Python, file reads did too. The plugin now makes no decision, so Claude Code asks as if the plugin were not installed. Thanks to [kta1kri](https://github.com/kta1kri) for reporting this.

## 0.2.45

- With command checks off, or protection paused, the hook now makes no decision, so only Claude Code's own permission settings apply. Before, the server's "allow" was passed on and every command was approved.
- When your free checks are used up and you chose to keep working without protection, commands are no longer judged by an approval you gave earlier in the session. Only Claude Code's own permission settings apply.

## 0.2.44

**Security fix: update recommended.**

- Files saved by a download command (`curl -o`, `curl > file`, `wget`, `| tee`) are now checked too. Before, only what the command printed was checked, so a page saved to a file and read afterwards reached Claude unchecked. A flagged file is moved to `~/.agentguards/quarantine/` and replaced with a notice, or with a cleaned copy when only hidden instructions or secrets were removed. Claude cannot read that folder. Thanks to [kta1kri](https://github.com/kta1kri) for reporting this.
- Downloads from a command that exits with an error are checked as well. For `>> file` and `tee -a`, only what the command added is checked, and only that is removed. A file is changed only when AgentGuards is sure the command wrote it and has kept the original; otherwise it is left as it is and Claude is told not to read it.
