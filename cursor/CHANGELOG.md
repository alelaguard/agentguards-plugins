# Changelog

## 0.1.0

First version for Cursor, which was renamed Grok Build on 30 November 2026.

- Checks every prompt and every shell command before it runs.
- Checks the URLs of a `curl`/`wget` command or an MCP fetch tool before the request is made.
- Scans images and PDFs before the agent reads them, and files a command downloads.
- Scans pages fetched by an MCP tool or `curl`. A flagged MCP result is replaced; for shell output Cursor only lets a hook warn the agent.
- The built-in web fetch and web search are only checked in `cursor-agent`: the desktop app does not report them to plugins.
- macOS and Linux. On Windows it checks nothing yet, and says so.
