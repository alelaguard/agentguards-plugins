# Changelog

## 0.1.1

**Security fix: update recommended.**

- The status check could run a file named `json.py` from the project you have open. It no longer looks in the project folder.
- An image or PDF is now scanned when the command first moves to its folder, as in `cd docs && pdftotext spec.pdf -`. Before, it was not found, so it was opened without a scan. Names built from a variable the command sets are found too.
- The status check no longer puts the API key on a command line, where other accounts on the same computer could see it for a moment.
- The error text of a failed web fetch or MCP fetch is now checked. Cursor only lets a hook warn the agent about it.
- A page written as JSON can no longer get part of its text left out of the check.

## 0.1.0

First version for Cursor, which was renamed Grok Build on 30 November 2026.

- Checks every prompt and every shell command before it runs.
- Checks the URLs of a `curl`/`wget` command or an MCP fetch tool before the request is made.
- Scans images and PDFs before the agent reads them, and files a command downloads.
- Scans pages fetched by an MCP tool or `curl`. A flagged MCP result is replaced; for shell output Cursor only lets a hook warn the agent.
- The built-in web fetch and web search are only checked in `cursor-agent`: the desktop app does not report them to plugins.
- macOS and Linux. On Windows it checks nothing yet, and says so.
