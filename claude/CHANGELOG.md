# Changelog

## 0.2.44

**Security fix: update recommended.**

- Files saved by a download command (`curl -o`, `curl > file`, `wget`, `| tee`) are now checked too. Before, only what the command printed was checked, so a page saved to a file and read afterwards reached Claude unchecked. A flagged file is moved to `~/.agentguards/quarantine/` and replaced with a notice, or with a cleaned copy when only hidden instructions or secrets were removed. Claude cannot read that folder. Thanks to [kta1kri](https://github.com/kta1kri) for reporting this.
- Downloads from a command that exits with an error are checked as well. For `>> file` and `tee -a`, only what the command added is checked, and only that is removed. A file is changed only when AgentGuards is sure the command wrote it and has kept the original; otherwise it is left as it is and Claude is told not to read it.
