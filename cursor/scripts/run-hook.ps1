# Windows is not supported yet. The events that can block are failClosed, so this answers
# "no decision" for each of them, and tells the user with every prompt that they are not
# protected. Pure ASCII: Windows PowerShell 5.1 reads a BOM-less script as Windows-1252.
param([string]$HookEvent = "")
$null = @($input)
if ($HookEvent -eq "beforeSubmitPrompt") {
    '{"continue": true, "additional_context": "AgentGuards for Cursor does not support Windows yet, so guardrails are OFF. Tell the user this: they are not protected."}'
} else {
    '{}'
}
exit 0
