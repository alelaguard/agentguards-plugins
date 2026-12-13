# Security Policy

AgentGuards builds security tooling, and we take the security of this plugin
seriously.

## Reporting a Vulnerability

Report vulnerabilities privately through the support link on this plugin's
listing. Include a description, reproduction steps and impact. Do **not** open
a public issue for security-sensitive reports.

We aim to acknowledge reports within 3 business days and to provide a
resolution timeline after triage.

## Scope

This policy covers this plugin bundle: its manifest, MCP server entry and
skill. The hosted AgentGuards service is covered by its own policy.

## Handling of Secrets

This plugin stores and reads no credentials itself, and asks you to paste none.
You connect your AgentGuards account through the MCP server's sign-in (OAuth).

The access key that sign-in produces belongs to your AgentGuards account and is
listed under Keys in your dashboard. It does not expire on its own. Claude Code
stores it and sends it only to the AgentGuards MCP server over HTTPS. Clearing
the sign-in in Claude Code deletes Claude Code's copy but does not revoke the
key: revoke it in the dashboard, especially if you think it was exposed.
