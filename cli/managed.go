package main

// Company install (Team rollout): `agentguards install --managed`, run once per laptop
// by the company's IT tool (Intune, Jamf, a script) as root / Administrator.
//
// It does NOT install the AgentGuards plugin. It copies the hook scripts into a folder
// only an admin can change, writes config.json there (server, this laptop's own key,
// the agents covered), and registers those scripts as MANAGED hooks with each agent,
// which users can't switch off:
//
//   - Claude Code: our own file in managed-settings.d/ (the company's
//     managed-settings.json is never touched).
//   - Codex: our entries merged into the system hooks.json (the company's entries are
//     kept), and requirements.toml pinning hooks on, only if that file doesn't exist.
//
// The hooks (claude 0.2.42+, codex 0.2.27+) know they run from the company folder and
// then read config.json only. A user's own plugin copy steps aside while the company
// copy is working, so nothing is checked twice.
//
// The laptop key: with --install-key (agi_…) the installer calls POST /v1/enroll and
// gets a key for this laptop alone. The install key itself is never saved anywhere.

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
)

// The hook scripts and the plugins' hooks.json, copied from claude/ and codex/ by
// sync-managed-hooks.sh (a test keeps them identical).
//
//go:embed managedhooks
var managedHooks embed.FS

const (
	defaultURL         = "https://prod.agentguards.co"
	claudeDropIn       = "50-agentguards.json" // the hooks look for exactly this name
	codexBackupSuffix  = ".agentguards-backup"
	requirementsHeader = "# Written by AgentGuards (agentguards install --managed)."
	installKeyEnv      = "AGENTGUARDS_INSTALL_KEY"
)

var installKeyRe = regexp.MustCompile(`^agi_[0-9a-f]{32}$`)

// errUnpinned: Codex is registered, but the company's requirements.toml lets users turn hooks off.
var errUnpinned = errors.New("hooks not pinned on")

// managedAgent describes one agent a company install can cover.
type managedAgent struct {
	ID      string   // config.json "agents" value, as the hooks compare it
	Name    string   // shown to IT
	Dir     string   // sub-folder of the company folder holding its scripts
	Scripts []string // files copied from managedhooks/<Dir>/
}

var managedAgents = []managedAgent{
	{ID: "claude-code", Name: "Claude Code", Dir: "claude",
		Scripts: []string{"run-hook.sh", "agentguards_hook.py", "agentguards_hook.ps1"}},
	{ID: "codex", Name: "Codex", Dir: "codex",
		Scripts: []string{"run-hook.sh", "agentguards_codex_hook.py", "agentguards_codex_hook.ps1"}},
}

// --- system paths (package vars so tests point them at a temporary folder) ------------

func programFiles() string {
	if p := os.Getenv("ProgramFiles"); p != "" {
		return p
	}
	return `C:\Program Files`
}

func programData() string {
	if p := os.Getenv("ProgramData"); p != "" {
		return p
	}
	return `C:\ProgramData`
}

// companyDir must match _company_dir() / Get-CompanyDir in the hooks.
var companyDir = func() string {
	switch runtime.GOOS {
	case "darwin":
		return "/Library/Application Support/AgentGuards"
	case "windows":
		return filepath.Join(programFiles(), "AgentGuards")
	}
	return "/opt/agentguards"
}

// claudeManagedDir holds managed-settings.json and managed-settings.d/.
var claudeManagedDir = func() string {
	switch runtime.GOOS {
	case "darwin":
		return "/Library/Application Support/ClaudeCode"
	case "windows":
		return filepath.Join(programFiles(), "ClaudeCode")
	}
	return "/etc/claude-code"
}

// codexSystemDir holds Codex's system hooks.json and requirements.toml.
var codexSystemDir = func() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(programData(), "OpenAI", "Codex")
	}
	return "/etc/codex"
}

var isAdmin = func() bool {
	if runtime.GOOS == "windows" {
		// Opening a raw disk needs an elevated token; a standard user gets "access denied".
		f, err := os.Open(`\\.\PHYSICALDRIVE0`)
		if err != nil {
			return false
		}
		f.Close()
		return true
	}
	return os.Geteuid() == 0
}

// winTool is a Windows system tool by its full path, so a folder earlier in PATH can't
// stand in for it while the installer runs as an administrator.
func winTool(name string) string {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	if name == "powershell" {
		return filepath.Join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	}
	return filepath.Join(root, "System32", name+".exe")
}

// sysRun runs a system tool (plutil, reg, icacls). Separate from `run`, which tests
// swap for fake agent CLIs.
var sysRun = func(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	return string(out), err
}

// claudeOtherPolicy reports a higher-ranked Claude Code policy source on this machine.
// Claude Code uses the FIRST source that has any policy (MDM profile / HKLM registry
// before managed-settings files) unless that source sets managedSourcesBehavior "merge",
// so with one present our managed-settings.d file is ignored. claude.ai server-managed
// settings rank higher still but can't be seen from here.
var claudeOtherPolicy = func() (where string, merges bool) {
	switch runtime.GOOS {
	case "darwin":
		p := "/Library/Managed Preferences/com.anthropic.claudecode.plist"
		if _, err := os.Stat(p); err != nil {
			return "", false
		}
		out, err := sysRun("plutil", "-extract", "managedSourcesBehavior", "raw", "-o", "-", p)
		return "the MDM profile com.anthropic.claudecode", err == nil && strings.TrimSpace(out) == "merge"
	case "windows":
		out, err := sysRun(winTool("reg"), "query", `HKLM\SOFTWARE\Policies\ClaudeCode`, "/v", "Settings")
		if err != nil {
			return "", false
		}
		return `the registry policy HKLM\SOFTWARE\Policies\ClaudeCode`, regSettingsMerge(out)
	}
	return "", false
}

// regSettingsMerge reads managedSourcesBehavior from `reg query … /v Settings` output.
func regSettingsMerge(out string) bool {
	for _, line := range strings.Split(out, "\n") {
		for _, typ := range []string{"REG_SZ", "REG_EXPAND_SZ"} {
			if i := strings.Index(line, typ); i >= 0 {
				var v struct {
					Behavior string `json:"managedSourcesBehavior"`
				}
				if json.Unmarshal([]byte(strings.TrimSpace(line[i+len(typ):])), &v) == nil {
					return v.Behavior == "merge"
				}
			}
		}
	}
	return false
}

// machineID is a hash of the OS machine id: stable across reinstalls (so the same laptop
// keeps one seat), and the raw id never leaves the machine.
var machineID = func() (string, error) {
	var raw string
	switch runtime.GOOS {
	case "linux":
		for _, p := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id"} {
			if b, err := os.ReadFile(p); err == nil && strings.TrimSpace(string(b)) != "" {
				raw = strings.TrimSpace(string(b))
				break
			}
		}
	case "darwin":
		out, err := sysRun("ioreg", "-rd1", "-c", "IOPlatformExpertDevice")
		if err == nil {
			if m := regexp.MustCompile(`"IOPlatformUUID"\s*=\s*"([^"]+)"`).FindStringSubmatch(out); m != nil {
				raw = m[1]
			}
		}
	case "windows":
		out, err := sysRun(winTool("reg"), "query", `HKLM\SOFTWARE\Microsoft\Cryptography`, "/v", "MachineGuid")
		if err == nil {
			if m := regexp.MustCompile(`MachineGuid\s+REG_SZ\s+(\S+)`).FindStringSubmatch(out); m != nil {
				raw = m[1]
			}
		}
	}
	if raw == "" {
		return "", errors.New("couldn't read this computer's machine ID")
	}
	sum := sha256.Sum256([]byte("agentguards-machine:" + raw))
	return hex.EncodeToString(sum[:]), nil
}

// --- company config -------------------------------------------------------------------

type companyConfig struct {
	URL       string   `json:"url"`
	APIKey    string   `json:"api_key"`
	Agents    []string `json:"agents"`
	Installer string   `json:"installer,omitempty"`
}

func companyConfigPath() string { return filepath.Join(companyDir(), "config.json") }

// readCompanyConfig applies the same rules as the hooks' _company_config().
func readCompanyConfig() (*companyConfig, error) {
	b, err := os.ReadFile(companyConfigPath())
	if err != nil {
		return nil, err
	}
	var c companyConfig
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("config.json is not valid JSON: %w", err)
	}
	c.APIKey = strings.TrimSpace(c.APIKey)
	c.URL = strings.TrimRight(strings.TrimSpace(c.URL), "/")
	if c.URL == "" {
		c.URL = defaultURL
	}
	switch {
	case !strings.HasPrefix(c.APIKey, "ag_"):
		return nil, errors.New("config.json has no AgentGuards key (ag_…)")
	case !strings.HasPrefix(c.URL, "https://"):
		return nil, errors.New("config.json's url must start with https://")
	case c.Agents == nil:
		return nil, errors.New("config.json has no agents list")
	}
	return &c, nil
}

// writeFileAtomic replaces path in one step, so a hook never reads half a file.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".agentguards-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), perm); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// mkdirOwned creates dir (and parents) readable by everyone, writable by admins only.
// It reports whether it created the final folder. A folder that already exists is left
// as it is: it may be the company's (e.g. /etc/codex).
func mkdirOwned(dir string) (bool, error) {
	if _, err := os.Stat(dir); err == nil {
		return false, nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return false, err
	}
	return true, os.Chmod(dir, 0o755)
}

// ownFolder makes one of OUR folders root-owned and admin-writable only, even if it
// existed before (created by someone else, or loosened later).
var ownFolder = func(dir string) error {
	if _, err := mkdirOwned(dir); err != nil {
		return err
	}
	if runtime.GOOS == "windows" {
		// Under Program Files. Administrators take ownership of everything in it and
		// every file's own rights are dropped, so all of it inherits Program Files'
		// rights (administrators change, users read) whatever was granted before.
		icacls := winTool("icacls")
		if out, err := sysRun(icacls, dir, "/setowner", "*S-1-5-32-544", "/T", "/C", "/Q"); err != nil {
			return fmt.Errorf("icacls /setowner: %v: %s", err, strings.TrimSpace(out))
		}
		if out, err := sysRun(icacls, dir, "/reset", "/T", "/C", "/Q"); err != nil {
			return fmt.Errorf("icacls /reset: %v: %s", err, strings.TrimSpace(out))
		}
		return nil
	}
	if err := os.Chown(dir, 0, 0); err != nil {
		return err
	}
	return os.Chmod(dir, 0o755)
}

// ensureOurFolder: a link or file where one of OUR folders belongs is removed, never
// followed, before the folder is (re)made ours.
func ensureOurFolder(dir string) error {
	if fi, err := os.Lstat(dir); err == nil && !fi.IsDir() {
		if err := os.Remove(dir); err != nil {
			return err
		}
	}
	return ownFolder(dir)
}

// lockDownWindowsDir gives Codex's folder under ProgramData the Program Files rights:
// Administrators own it, Administrators and SYSTEM change it, Users only read. Done
// whether or not we created it: ProgramData lets any user create a folder, and the
// user who did would own it and could later edit or replace Codex's policy files.
var lockDownWindowsDir = func(dir string) error {
	if runtime.GOOS != "windows" {
		return nil
	}
	icacls := winTool("icacls")
	for _, args := range [][]string{
		{dir, "/setowner", "*S-1-5-32-544", "/T", "/C", "/Q"},
		{dir, "/reset", "/T", "/C", "/Q"}, // drop rights set on single files
		{dir, "/inheritance:r", "/grant:r", "*S-1-5-32-544:(OI)(CI)F", "/grant:r", "*S-1-5-18:(OI)(CI)F",
			"/grant:r", "*S-1-5-32-545:(OI)(CI)RX"},
	} {
		if out, err := sysRun(icacls, args...); err != nil {
			return fmt.Errorf("icacls %s: %v: %s", args[1], err, strings.TrimSpace(out))
		}
	}
	return nil
}

// --- hook registrations ---------------------------------------------------------------

// Events the company install registers. Usage reports (Stop, SubagentStop, UsageTick)
// are an opt-in individual feature and stay out of a company install.
var skipManagedEvent = map[string]bool{"Stop": true, "SubagentStop": true, "UsageTick": true}

// hookEventArg is the event name a plugin hook command passes to its script (last word).
func hookEventArg(cmd string) string {
	f := strings.Fields(cmd)
	if len(f) == 0 {
		return ""
	}
	return f[len(f)-1]
}

// shQuote quotes a path for sh/bash.
func shQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func winPowerShellCommand(script, event string) string {
	return fmt.Sprintf(`powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%s" %s`, script, event)
}

// claudeCommand: on Windows Claude Code runs hook commands in Git Bash, or PowerShell
// without it. This line works in both, and `exit $LASTEXITCODE` keeps the hook's exit
// code (2 = block) in PowerShell; in bash the variable is empty and `exit` keeps it too.
func claudeCommand(goos, dir, event string) string {
	if goos == "windows" {
		return winPowerShellCommand(dir+`\claude\agentguards_hook.ps1`, event) + "; exit $LASTEXITCODE"
	}
	return shQuote(dir+"/claude/run-hook.sh") + " " + event
}

func codexCommand(goos, dir, event string) (command, commandWindows string) {
	if goos == "windows" {
		c := winPowerShellCommand(dir+`\codex\agentguards_codex_hook.ps1`, event)
		return c, c
	}
	return "sh " + shQuote(dir+"/codex/run-hook.sh") + " " + event, ""
}

type hookGroup struct {
	Matcher string           `json:"matcher,omitempty"`
	Hooks   []map[string]any `json:"hooks"`
}

func pluginHooks(agentDir string) (map[string][]hookGroup, error) {
	b, err := managedHooks.ReadFile("managedhooks/" + agentDir + "/hooks.json")
	if err != nil {
		return nil, err
	}
	var f struct {
		Hooks map[string][]hookGroup `json:"hooks"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, err
	}
	return f.Hooks, nil
}

// managedHooksFor turns the plugin's hooks.json into the managed one: same events,
// matchers, timeouts and status messages; commands pointing at the company folder.
func managedHooksFor(agentDir, goos, dir string) (map[string][]hookGroup, error) {
	src, err := pluginHooks(agentDir)
	if err != nil {
		return nil, err
	}
	out := map[string][]hookGroup{}
	for event, groups := range src {
		for _, g := range groups {
			var hs []map[string]any
			for _, h := range g.Hooks {
				cmd, _ := h["command"].(string)
				arg := hookEventArg(cmd)
				if arg == "" || skipManagedEvent[arg] {
					continue
				}
				n := map[string]any{}
				for k, v := range h {
					n[k] = v
				}
				if agentDir == "claude" {
					n["command"] = claudeCommand(goos, dir, arg)
				} else {
					c, cw := codexCommand(goos, dir, arg)
					n["command"] = c
					delete(n, "commandWindows")
					if cw != "" {
						n["commandWindows"] = cw
					}
				}
				hs = append(hs, n)
			}
			if len(hs) > 0 {
				out[event] = append(out[event], hookGroup{Matcher: g.Matcher, Hooks: hs})
			}
		}
	}
	return out, nil
}

func claudeDropInPath() string {
	return filepath.Join(claudeManagedDir(), "managed-settings.d", claudeDropIn)
}

func installClaude(onlyManaged bool) error {
	hooks, err := managedHooksFor("claude", runtime.GOOS, companyDir())
	if err != nil {
		return err
	}
	body := map[string]any{"hooks": hooks}
	if onlyManaged {
		body["allowManagedHooksOnly"] = true
	}
	b, err := json.MarshalIndent(body, "", "  ")
	if err != nil {
		return err
	}
	p := claudeDropInPath()
	if _, err := mkdirOwned(filepath.Dir(p)); err != nil {
		return err
	}
	return writeFileAtomic(p, append(b, '\n'), 0o644)
}

func uninstallClaude() error {
	if err := os.Remove(claudeDropInPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func codexHooksPath() string        { return filepath.Join(codexSystemDir(), "hooks.json") }
func codexRequirementsPath() string { return filepath.Join(codexSystemDir(), "requirements.toml") }

// isOurs: a handler whose command runs a script from the company folder.
func isOurs(h any, dir string) bool {
	m, ok := h.(map[string]any)
	if !ok {
		return false
	}
	for _, k := range []string{"command", "commandWindows"} {
		if s, _ := m[k].(string); s != "" && strings.Contains(s, dir) {
			return true
		}
	}
	return false
}

// withoutOurHooks removes our handlers from a hooks.json "hooks" object, keeping every
// other entry exactly as it was (unknown fields included).
func withoutOurHooks(hooks map[string]any, dir string) map[string]any {
	out := map[string]any{}
	for event, v := range hooks {
		groups, ok := v.([]any)
		if !ok {
			out[event] = v
			continue
		}
		var kept []any
		for _, g := range groups {
			gm, ok := g.(map[string]any)
			if !ok {
				kept = append(kept, g)
				continue
			}
			hs, ok := gm["hooks"].([]any)
			if !ok {
				kept = append(kept, g)
				continue
			}
			var keepHs []any
			for _, h := range hs {
				if !isOurs(h, dir) {
					keepHs = append(keepHs, h)
				}
			}
			if len(keepHs) == 0 {
				continue
			}
			ng := map[string]any{}
			for k, x := range gm {
				ng[k] = x
			}
			ng["hooks"] = keepHs
			kept = append(kept, ng)
		}
		if len(kept) > 0 {
			out[event] = kept
		}
	}
	return out
}

func readCodexHooksFile() (map[string]any, bool, error) {
	b, err := os.ReadFile(codexHooksPath())
	if errors.Is(err, os.ErrNotExist) {
		return map[string]any{}, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil || doc == nil {
		return nil, true, fmt.Errorf("%s is not valid JSON, so it was left alone: fix or remove it, then run this again", codexHooksPath())
	}
	return doc, true, nil
}

func hooksObject(doc map[string]any) map[string]any {
	if h, ok := doc["hooks"].(map[string]any); ok {
		return h
	}
	return map[string]any{}
}

// installCodex returns advice for IT when it can't write requirements.toml itself.
func installCodex(onlyManaged bool) (advice []string, err error) {
	dir := companyDir()
	ours, err := managedHooksFor("codex", runtime.GOOS, dir)
	if err != nil {
		return nil, err
	}
	if _, err := mkdirOwned(codexSystemDir()); err != nil {
		return nil, err
	}
	if err := lockDownWindowsDir(codexSystemDir()); err != nil {
		return nil, fmt.Errorf("restricting %s to administrators: %w", codexSystemDir(), err)
	}
	doc, existed, err := readCodexHooksFile()
	if err != nil {
		return nil, err
	}
	// Back up the company's own file, once. A file holding nothing but our own hooks is
	// from an earlier install: backing it up would make uninstall keep it as theirs.
	if existed && !onlyOurCodexHooks(doc, dir) {
		backup := codexHooksPath() + codexBackupSuffix
		if _, err := os.Stat(backup); errors.Is(err, os.ErrNotExist) {
			b, _ := os.ReadFile(codexHooksPath())
			if err := writeFileAtomic(backup, b, 0o644); err != nil {
				return nil, err
			}
		}
	}
	hooks := withoutOurHooks(hooksObject(doc), dir)
	// Round-trip ours through JSON so they merge as the same generic values.
	var oursGeneric map[string]any
	b, _ := json.Marshal(ours)
	_ = json.Unmarshal(b, &oursGeneric)
	for event, groups := range oursGeneric {
		existing, _ := hooks[event].([]any)
		hooks[event] = append(existing, groups.([]any)...)
	}
	doc["hooks"] = hooks
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := writeFileAtomic(codexHooksPath(), append(out, '\n'), 0o644); err != nil {
		return nil, err
	}
	return writeCodexRequirements(onlyManaged)
}

// onlyOurCodexHooks: the hooks file has nothing but AgentGuards' own entries.
func onlyOurCodexHooks(doc map[string]any, dir string) bool {
	for k := range doc {
		if k != "hooks" {
			return false
		}
	}
	return len(withoutOurHooks(hooksObject(doc), dir)) == 0
}

func ourRequirements(onlyManaged bool) string {
	var b strings.Builder
	b.WriteString(requirementsHeader + " Removed by uninstall --managed.\n")
	b.WriteString("# Keeps Codex hooks on, so a user setting can't switch off the company's AgentGuards hooks.\n")
	if onlyManaged {
		b.WriteString("allow_managed_hooks_only = true\n")
	}
	b.WriteString("\n[features]\nhooks = true\n")
	return b.String()
}

// hooksPinnedOn: requirements.toml sets [features] hooks = true. Without it a user's own
// `hooks = false` switches the managed hooks off too (seen with Codex 0.172).
var hooksPinRe = regexp.MustCompile(`(?m)^\s*hooks\s*=\s*true\s*(#.*)?$`)

func hooksPinnedOn(b []byte) bool { return hooksPinRe.Match(b) }

func codexUnpinnedMessage(p string) string {
	return fmt.Sprintf("Codex: %s doesn't keep hooks on, so a user can switch the AgentGuards hooks off "+
		"in their own config. Add this to it (it's the company's file, so it was not changed):\n      [features]\n      hooks = true", p)
}

// writeCodexRequirements returns advice, and a problem when the company's own file
// leaves hooks switchable.
func writeCodexRequirements(onlyManaged bool) ([]string, error) {
	p := codexRequirementsPath()
	b, err := os.ReadFile(p)
	if err == nil && !strings.HasPrefix(string(b), requirementsHeader) {
		// The company's own policy file: never edited, only advised on.
		var advice []string
		if onlyManaged {
			advice = append(advice, fmt.Sprintf("--only-managed-hooks: add this top-level line to %s:\n      allow_managed_hooks_only = true", p))
		}
		if !hooksPinnedOn(b) {
			return advice, errUnpinned
		}
		return advice, nil
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return nil, writeFileAtomic(p, []byte(ourRequirements(onlyManaged)), 0o644)
}

func uninstallCodex() error {
	dir := companyDir()
	doc, existed, err := readCodexHooksFile()
	if err != nil {
		return err
	}
	if existed {
		hooks := withoutOurHooks(hooksObject(doc), dir)
		// The backup exists only when the company had this file before us.
		_, berr := os.Stat(codexHooksPath() + codexBackupSuffix)
		weCreatedIt := errors.Is(berr, os.ErrNotExist)
		if weCreatedIt && len(hooks) == 0 {
			if err := os.Remove(codexHooksPath()); err != nil {
				return err
			}
		} else {
			doc["hooks"] = hooks
			out, err := json.MarshalIndent(doc, "", "  ")
			if err != nil {
				return err
			}
			if err := writeFileAtomic(codexHooksPath(), append(out, '\n'), 0o644); err != nil {
				return err
			}
		}
	}
	_ = os.Remove(codexHooksPath() + codexBackupSuffix)
	if b, err := os.ReadFile(codexRequirementsPath()); err == nil && strings.HasPrefix(string(b), requirementsHeader) {
		if err := os.Remove(codexRequirementsPath()); err != nil {
			return err
		}
	}
	return nil
}

// --- scripts --------------------------------------------------------------------------

func installScripts(a managedAgent) error {
	dest := filepath.Join(companyDir(), a.Dir)
	if err := ensureOurFolder(dest); err != nil {
		return err
	}
	// Only our scripts stay. Anything else here was put there by someone else, perhaps
	// while the folder was writable: Python imports modules from the script's own
	// folder first, so a planted json.py would run in every user's hook.
	keep := map[string]bool{}
	for _, name := range a.Scripts {
		keep[name] = true
	}
	entries, err := os.ReadDir(dest)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if !keep[e.Name()] {
			if err := os.RemoveAll(filepath.Join(dest, e.Name())); err != nil {
				return err
			}
		}
	}
	for _, name := range a.Scripts {
		b, err := managedHooks.ReadFile("managedhooks/" + a.Dir + "/" + name)
		if err != nil {
			return err
		}
		perm := os.FileMode(0o644)
		if strings.HasSuffix(name, ".sh") {
			perm = 0o755
		}
		if err := writeFileAtomic(filepath.Join(dest, name), b, perm); err != nil {
			return err
		}
	}
	return nil
}

// scriptsMatch compares the installed scripts with the ones in this installer.
func scriptsMatch(a managedAgent) (missing, changed []string) {
	for _, name := range a.Scripts {
		want, _ := managedHooks.ReadFile("managedhooks/" + a.Dir + "/" + name)
		got, err := os.ReadFile(filepath.Join(companyDir(), a.Dir, name))
		switch {
		case err != nil:
			missing = append(missing, name)
		case string(got) != string(want):
			changed = append(changed, name)
		}
	}
	return missing, changed
}

func installerBinaryName() string {
	if runtime.GOOS == "windows" {
		return "agentguards.exe"
	}
	return "agentguards"
}

// copySelf puts this installer in the company folder, so IT's detection and uninstall
// scripts run the same version that installed.
var copySelf = func() error {
	src, err := os.Executable()
	if err != nil {
		return err
	}
	dest := filepath.Join(companyDir(), installerBinaryName())
	if s, err1 := filepath.EvalSymlinks(src); err1 == nil {
		if d, err2 := filepath.EvalSymlinks(dest); err2 == nil && s == d {
			return nil
		}
	}
	// On Linux, read the running program itself: the file at src could have been
	// swapped since it started (IT's detection and uninstall run this copy as root).
	from := src
	if runtime.GOOS == "linux" {
		from = "/proc/self/exe"
	}
	b, err := os.ReadFile(from)
	if err != nil {
		return err
	}
	return writeFileAtomic(dest, b, 0o755)
}

// --- enrollment -----------------------------------------------------------------------

func enroll(base, installKey string) (string, error) {
	mid, err := machineID()
	if err != nil {
		return "", err
	}
	host, _ := os.Hostname()
	var res struct {
		APIKey string `json:"api_key"`
		Error  string `json:"error"`
	}
	status, err := postJSONTo(base, "/v1/enroll", map[string]string{
		"install_key": installKey, "machine_id": mid, "hostname": host, "os": runtime.GOOS,
	}, "", &res)
	if err != nil {
		return "", fmt.Errorf("could not reach AgentGuards at %s: %w", base, err)
	}
	if status == 200 && validKey(res.APIKey) {
		return res.APIKey, nil
	}
	switch res.Error {
	case "invalid_install_key":
		return "", errors.New("the install key was not accepted: it is wrong, mistyped or revoked")
	case "install_key_expired":
		return "", errors.New("the install key has expired: create a new one on the dashboard's Laptops page")
	case "plan_not_eligible":
		return "", errors.New("install keys need an active Team plan")
	case "seat_limit_reached":
		return "", errors.New("all seats are in use: add seats, or remove a laptop on the dashboard's Laptops page")
	case "rate_limited":
		return "", errors.New("too many laptops enrolling at once: try again in a minute")
	}
	return "", fmt.Errorf("enrollment failed (HTTP %d %s)", status, res.Error)
}

// --- commands -------------------------------------------------------------------------

func parseManagedAgents(s string) ([]managedAgent, error) {
	want := map[string]bool{}
	for _, id := range strings.Split(s, ",") {
		if id = strings.TrimSpace(id); id != "" {
			want[id] = true
		}
	}
	var picked []managedAgent
	for _, a := range managedAgents {
		if want[a.ID] {
			picked = append(picked, a)
			delete(want, a.ID)
		}
	}
	for id := range want {
		return nil, fmt.Errorf("unknown agent %q (choose from: claude-code, codex)", id)
	}
	if len(picked) == 0 {
		return nil, errors.New("--agents is empty")
	}
	return picked, nil
}

func hasManagedFlag(args []string) bool {
	for _, a := range args {
		if a == "--managed" || a == "-managed" || a == "--managed=true" || a == "-managed=true" {
			return true
		}
	}
	return false
}

func notAdminError() error {
	if runtime.GOOS == "windows" {
		return errors.New("a company install must run as Administrator (Intune runs it as SYSTEM)")
	}
	return errors.New("a company install must run as root (sudo, or your MDM's root policy)")
}

func cmdInstallManaged(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("install --managed", flag.ContinueOnError)
	fs.Bool("managed", true, "company install for every user of this computer (run as root/Administrator)")
	installKey := fs.String("install-key", "", "install key (agi_…) from the dashboard's Laptops page; or set "+installKeyEnv)
	key := fs.String("key", "", "use this ag_ key instead of enrolling (self-hosted, or a single machine)")
	url := fs.String("url", defaultURL, "AgentGuards server (https://)")
	agentsFlag := fs.String("agents", "claude-code,codex", "agents to protect")
	onlyManaged := fs.Bool("only-managed-hooks", false, "also stop every non-company hook from running in these agents")
	reEnroll := fs.Bool("re-enroll", false, "get a new key for this laptop even if the current one works")
	fs.Bool("yes", true, "accepted for compatibility; a company install never asks")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !isAdmin() {
		return notAdminError()
	}
	agents, err := parseManagedAgents(*agentsFlag)
	if err != nil {
		return err
	}
	base := strings.TrimRight(strings.TrimSpace(*url), "/")
	if !strings.HasPrefix(base, "https://") {
		return errors.New("--url must start with https://")
	}
	ik := strings.TrimSpace(*installKey)
	if ik == "" {
		ik = strings.TrimSpace(os.Getenv(installKeyEnv))
	}

	fmt.Fprintf(out, "AgentGuards company install %s (%s/%s)\n\n", version, runtime.GOOS, runtime.GOARCH)

	// 1. The laptop's key, before anything is written: a failed enrollment changes nothing.
	apiKey := strings.TrimSpace(*key)
	switch {
	case apiKey != "":
		if !validKey(apiKey) {
			return errors.New("--key must be an AgentGuards key (starts with ag_)")
		}
		if keyStatusAt(base, apiKey) == "rejected" {
			return fmt.Errorf("AgentGuards at %s rejected --key (revoked or unknown)", base)
		}
		fmt.Fprintln(out, "Using the key given with --key.")
	default:
		c, err := readCompanyConfig()
		if err == nil && c.URL == base && !*reEnroll {
			// A key from a file non-admins could have written may be theirs: reusing it
			// would send every user's prompts to their account.
			if bad := unsafePerms([]string{companyDir(), companyConfigPath()}); len(bad) > 0 {
				fmt.Fprintf(out, "⚠ Not reusing the key in %s: %s.\n", companyConfigPath(), strings.Join(bad, "; "))
				c = nil
			}
		}
		if c != nil && err == nil && c.URL == base && !*reEnroll {
			switch keyStatusAt(base, c.APIKey) {
			case "works":
				apiKey = c.APIKey
				fmt.Fprintln(out, "This laptop is already enrolled; keeping its key.")
			case "unknown":
				apiKey = c.APIKey
				fmt.Fprintf(out, "⚠ Couldn't reach %s to test this laptop's key; keeping it.\n", base)
			default:
				fmt.Fprintln(out, "This laptop's key was revoked; enrolling again.")
			}
		}
		if apiKey == "" {
			if ik == "" {
				return fmt.Errorf("give an install key: --install-key agi_… (or set %s). Create one on the dashboard's Laptops page", installKeyEnv)
			}
			if !installKeyRe.MatchString(ik) {
				return errors.New("the install key should look like agi_ followed by 32 letters and digits")
			}
			k, err := enroll(base, ik)
			if err != nil {
				return err
			}
			apiKey = k
			fmt.Fprintln(out, "✓ Enrolled this laptop: it has its own key now (the install key is not stored).")
		}
	}

	// 2. Scripts, then config.json, then the registrations that make agents run them.
	if err := ensureOurFolder(companyDir()); err != nil {
		return fmt.Errorf("creating %s: %w", companyDir(), err)
	}
	selected := map[string]bool{}
	for _, a := range agents {
		selected[a.ID] = true
		if err := installScripts(a); err != nil {
			return fmt.Errorf("copying the %s hook scripts: %w", a.Name, err)
		}
	}
	if err := copySelf(); err != nil {
		fmt.Fprintf(out, "⚠ Couldn't copy the installer into %s (%v); uninstall and doctor will need a downloaded copy.\n", companyDir(), err)
	}
	ids := make([]string, len(agents))
	for i, a := range agents {
		ids[i] = a.ID
	}
	cfg := companyConfig{URL: base, APIKey: apiKey, Agents: ids, Installer: version}
	b, _ := json.MarshalIndent(cfg, "", "  ")
	// Readable by every user: the hooks run as the user and send this key. It can't be
	// changed by them, and it is this laptop's key alone (revocable on the dashboard).
	if err := writeFileAtomic(companyConfigPath(), append(b, '\n'), 0o644); err != nil {
		return fmt.Errorf("writing %s: %w", companyConfigPath(), err)
	}
	fmt.Fprintf(out, "✓ Hook scripts and settings in %s\n", companyDir())

	var problems, advice []string
	for _, a := range managedAgents {
		if !selected[a.ID] {
			// Covered before, not now: take it out.
			if a.ID == "claude-code" {
				err = uninstallClaude()
			} else {
				err = uninstallCodex()
			}
			if err == nil {
				err = os.RemoveAll(filepath.Join(companyDir(), a.Dir))
			}
			if err != nil {
				problems = append(problems, fmt.Sprintf("removing %s: %v", a.Name, err))
			}
			continue
		}
		switch a.ID {
		case "claude-code":
			if err := installClaude(*onlyManaged); err != nil {
				problems = append(problems, fmt.Sprintf("Claude Code: %v", err))
				continue
			}
			fmt.Fprintf(out, "✓ Claude Code: managed hooks in %s\n", claudeDropInPath())
			if where, merges := claudeOtherPolicy(); where != "" && !merges {
				problems = append(problems, claudeShadowedMessage(where))
			}
		case "codex":
			adv, err := installCodex(*onlyManaged)
			advice = append(advice, adv...)
			if errors.Is(err, errUnpinned) {
				fmt.Fprintf(out, "✓ Codex: managed hooks in %s\n", codexHooksPath())
				problems = append(problems, codexUnpinnedMessage(codexRequirementsPath()))
				continue
			}
			if err != nil {
				problems = append(problems, fmt.Sprintf("Codex: %v", err))
				continue
			}
			fmt.Fprintf(out, "✓ Codex: managed hooks in %s\n", codexHooksPath())
		}
	}

	if warn := hookRuntimeWarning(); warn != "" {
		problems = append(problems, warn)
	}
	for _, a := range advice {
		fmt.Fprintf(out, "\n• %s\n", a)
	}
	if len(problems) > 0 {
		for _, p := range problems {
			fmt.Fprintf(out, "\n✗ %s\n", p)
		}
		return fmt.Errorf("the company install is incomplete (%d problem(s) above)", len(problems))
	}
	fmt.Fprintln(out, "\n✓ Done. Users can't switch these hooks off in their settings. Agents already open pick them up after a restart.")
	fmt.Fprintf(out, "  Check this laptop anytime: %s doctor --managed\n", filepath.Join(companyDir(), installerBinaryName()))
	return nil
}

func claudeShadowedMessage(where string) string {
	return fmt.Sprintf("Claude Code also gets policy from %s, and then ignores managed-settings files, "+
		"including AgentGuards'. Add \"managedSourcesBehavior\": \"merge\" to that policy, or copy the "+
		"\"hooks\" from %s into it. Until then the company install doesn't protect Claude Code "+
		"(a user's own AgentGuards plugin, if installed, keeps checking).", where, claudeDropInPath())
}

func cmdUninstallManaged(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("uninstall --managed", flag.ContinueOnError)
	fs.Bool("managed", true, "remove the company install")
	fs.Bool("yes", true, "accepted for compatibility; a company uninstall never asks")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !isAdmin() {
		return notAdminError()
	}
	var failed []string
	if err := uninstallClaude(); err != nil {
		failed = append(failed, fmt.Sprintf("Claude Code: %v", err))
	} else {
		fmt.Fprintln(out, "✓ Removed the Claude Code managed hooks")
	}
	if err := uninstallCodex(); err != nil {
		failed = append(failed, fmt.Sprintf("Codex: %v", err))
	} else {
		fmt.Fprintln(out, "✓ Removed the Codex managed hooks")
	}
	// The folder last, and only once nothing points at it any more.
	if len(failed) == 0 {
		if later, err := removeCompanyDir(); err != nil {
			failed = append(failed, err.Error())
		} else if later {
			fmt.Fprintf(out, "✓ Removed %s (its last file, this program, goes a few seconds after it exits)\n", companyDir())
		} else {
			fmt.Fprintf(out, "✓ Removed %s\n", companyDir())
		}
	}
	if len(failed) > 0 {
		for _, f := range failed {
			fmt.Fprintf(out, "✗ %s\n", f)
		}
		return errors.New("the company install was not fully removed")
	}
	fmt.Fprintln(out, "\nThis laptop's key still holds a seat: remove the laptop on the dashboard's Laptops page to free it.")
	return nil
}

// removeCompanyDir deletes the company folder. A running Windows .exe can't be deleted,
// so when this installer runs from that folder (IT's uninstall command does) everything
// else goes now and the rest is handed to a helper that finishes once it has exited.
func removeCompanyDir() (later bool, err error) {
	dir := companyDir()
	self, _ := os.Executable()
	if self != "" {
		if s, err := filepath.EvalSymlinks(self); err == nil {
			self = s
		}
	}
	if runtime.GOOS == "windows" && self != "" && strings.EqualFold(filepath.Dir(self), dir) {
		entries, err := os.ReadDir(dir)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return false, err
		}
		for _, e := range entries {
			p := filepath.Join(dir, e.Name())
			if strings.EqualFold(p, self) {
				continue
			}
			if err := os.RemoveAll(p); err != nil {
				return false, err
			}
		}
		if err := removeAfterExit(dir, self); err != nil {
			return false, fmt.Errorf("removed everything but %s, which is running: delete the %s folder once this finishes (%v)", self, dir, err)
		}
		return true, nil
	}
	return false, os.RemoveAll(dir)
}

// --- doctor --managed -----------------------------------------------------------------

// unsafePerm reports a file or folder a non-admin could change (Unix only).
var unsafePerm = func(path string) string {
	if runtime.GOOS == "windows" {
		return ""
	}
	st, err := os.Stat(path)
	if err != nil {
		return ""
	}
	if st.Mode().Perm()&0o022 != 0 {
		return fmt.Sprintf("%s can be changed by non-admin users (mode %v)", path, st.Mode().Perm())
	}
	if uid, ok := fileOwner(st); ok && uid != 0 {
		return fmt.Sprintf("%s is owned by user id %d, not root", path, uid)
	}
	return ""
}

// unsafePerms reports the paths a non-admin could change: Unix modes and owners, or
// on Windows the owner and access rules (one PowerShell call for all of them).
var unsafePerms = func(paths []string) []string {
	if runtime.GOOS == "windows" {
		return winUnsafe(paths)
	}
	var bad []string
	for _, p := range paths {
		if msg := unsafePerm(p); msg != "" {
			bad = append(bad, msg)
		}
	}
	return bad
}

// winUnsafePS prints "path<TAB>who" for each path someone other than Administrators,
// SYSTEM, TrustedInstaller or a member of the local Administrators group owns or may
// write, delete or re-permission. Rules that only pass to new children are skipped.
const winUnsafePS = `$ErrorActionPreference = 'Stop'
$ok = @('S-1-5-32-544', 'S-1-5-18', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
try { $ok += @(Get-LocalGroupMember -SID 'S-1-5-32-544' | ForEach-Object { $_.SID.Value }) } catch {}
$sid = [Security.Principal.SecurityIdentifier]
foreach ($p in ($env:AG_PATHS -split "\n")) {
  if (-not $p -or -not (Test-Path -LiteralPath $p)) { continue }
  try { $a = Get-Acl -LiteralPath $p } catch { "$p` + "`t" + `couldn't read its permissions: $($_.Exception.Message)"; continue }
  $who = @()
  if ($ok -notcontains $a.GetOwner($sid).Value) { $who += "owner $($a.Owner)" }
  foreach ($r in $a.GetAccessRules($true, $true, $sid)) {
    if ($r.AccessControlType -ne 'Allow') { continue }
    if ($r.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) { continue }
    if ($ok -contains $r.IdentityReference.Value) { continue }
    if (([long]$r.FileSystemRights -band 0x500D0046L) -eq 0) { continue }
    try { $who += $r.IdentityReference.Translate([Security.Principal.NTAccount]).Value } catch { $who += $r.IdentityReference.Value }
  }
  if ($who) { "$p` + "`t" + `$(($who | Select-Object -Unique) -join ', ')" }
}
'AGDONE'`

// withoutPSModulePath drops PSModulePath from env. Started from PowerShell 7 (an admin's
// shell, a CI step), we inherit its module path, and Windows PowerShell 5.1 then loads
// 7's Microsoft.PowerShell.Security and Get-Acl fails for every path. Unset, 5.1 builds
// its own default path.
func withoutPSModulePath(env []string) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		if k, _, _ := strings.Cut(kv, "="); strings.EqualFold(k, "PSModulePath") {
			continue
		}
		out = append(out, kv)
	}
	return out
}

func winUnsafe(paths []string) []string {
	cmd := exec.Command(winTool("powershell"), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", winUnsafePS)
	cmd.Env = append(withoutPSModulePath(os.Environ()), "AG_PATHS="+strings.Join(paths, "\n"))
	b, err := cmd.Output()
	text := strings.ReplaceAll(string(b), "\r", "")
	if err != nil || !strings.Contains(text, "AGDONE") {
		return []string{fmt.Sprintf("couldn't check who can change %s (PowerShell: %v)", strings.Join(paths, ", "), err)}
	}
	var bad []string
	for _, line := range strings.Split(text, "\n") {
		if p, who, found := strings.Cut(line, "\t"); found {
			bad = append(bad, fmt.Sprintf("%s can be changed by non-admin users (%s)", p, who))
		}
	}
	return bad
}

func cmdDoctorManaged(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("doctor --managed", flag.ContinueOnError)
	fs.Bool("managed", true, "check the company install")
	offline := fs.Bool("offline", false, "don't test the key with the server")
	if err := fs.Parse(args); err != nil {
		return err
	}
	fmt.Fprintf(out, "AgentGuards company install check (%s, %s/%s)\n\n", version, runtime.GOOS, runtime.GOARCH)
	problems := 0
	ok := func(format string, a ...any) { fmt.Fprintf(out, "✓ %s\n", fmt.Sprintf(format, a...)) }
	note := func(format string, a ...any) { fmt.Fprintf(out, "• %s\n", fmt.Sprintf(format, a...)) }
	bad := func(format string, a ...any) {
		problems++
		fmt.Fprintf(out, "✗ %s\n", fmt.Sprintf(format, a...))
	}

	cfg, err := readCompanyConfig()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			bad("not installed: no %s", companyConfigPath())
		} else {
			bad("%s: %v", companyConfigPath(), err)
		}
		return fmt.Errorf("%d problem(s) found", problems)
	}
	ok("settings in %s (server %s, key starts %s…)", companyConfigPath(), cfg.URL, cfg.APIKey[:min(6, len(cfg.APIKey))])

	var paths []string
	paths = append(paths, companyDir(), companyConfigPath())
	covered := map[string]bool{}
	for _, id := range cfg.Agents {
		covered[id] = true
	}
	for _, a := range managedAgents {
		if !covered[a.ID] {
			continue
		}
		missing, changed := scriptsMatch(a)
		switch {
		case len(missing) > 0:
			bad("%s: hook scripts missing (%s) — run install --managed again", a.Name, strings.Join(missing, ", "))
		case len(changed) > 0:
			bad("%s: hook scripts differ from this installer's (%s) — run install --managed with this version", a.Name, strings.Join(changed, ", "))
		default:
			ok("%s: hook scripts in place", a.Name)
		}
		paths = append(paths, filepath.Join(companyDir(), a.Dir))
		for _, s := range a.Scripts {
			paths = append(paths, filepath.Join(companyDir(), a.Dir, s))
		}

		switch a.ID {
		case "claude-code":
			paths = append(paths, filepath.Dir(claudeDropInPath()), claudeDropInPath())
			if msg := checkClaudeRegistration(); msg != "" {
				bad("Claude Code: %s", msg)
			} else {
				ok("Claude Code: managed hooks registered in %s", claudeDropInPath())
			}
			if where, merges := claudeOtherPolicy(); where != "" && !merges {
				bad("%s", claudeShadowedMessage(where))
			}
			note("Claude Code: if your organization uses claude.ai server-managed settings, they take priority over this file too; set \"managedSourcesBehavior\": \"merge\" there.")
		case "codex":
			paths = append(paths, codexSystemDir(), codexHooksPath(), codexRequirementsPath())
			if msg := checkCodexRegistration(); msg != "" {
				bad("Codex: %s", msg)
			} else {
				ok("Codex: managed hooks registered in %s", codexHooksPath())
			}
			if b, err := os.ReadFile(codexRequirementsPath()); err != nil {
				bad("Codex: no %s, so a user can switch the hooks off in their own config — run install --managed again", codexRequirementsPath())
			} else if !hooksPinnedOn(b) {
				bad("%s", codexUnpinnedMessage(codexRequirementsPath()))
			} else {
				ok("Codex: hooks pinned on in %s", codexRequirementsPath())
			}
		}
	}
	for _, msg := range unsafePerms(paths) {
		bad("%s", msg)
	}
	if warn := hookRuntimeWarning(); warn != "" {
		bad("%s", warn)
	}
	if *offline {
		note("key not tested (--offline)")
	} else {
		switch keyStatusAt(cfg.URL, cfg.APIKey) {
		case "works":
			ok("the server accepted this laptop's key")
		case "rejected":
			bad("the server rejected this laptop's key (revoked, or the laptop was removed): run install --managed --install-key … again")
		default:
			note("couldn't reach %s to test the key (not counted as a problem)", cfg.URL)
		}
	}
	if problems > 0 {
		return fmt.Errorf("%d problem(s) found", problems)
	}
	fmt.Fprintln(out, "\nAll good.")
	return nil
}

func checkClaudeRegistration() string {
	b, err := os.ReadFile(claudeDropInPath())
	if err != nil {
		return fmt.Sprintf("%s is missing — run install --managed again", claudeDropInPath())
	}
	var f struct {
		Hooks map[string][]hookGroup `json:"hooks"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		return fmt.Sprintf("%s is not valid JSON", claudeDropInPath())
	}
	want, _ := managedHooksFor("claude", runtime.GOOS, companyDir())
	return missingEvents(want, func(event, cmd string) bool {
		for _, g := range f.Hooks[event] {
			for _, h := range g.Hooks {
				if c, _ := h["command"].(string); c == cmd {
					return true
				}
			}
		}
		return false
	})
}

func checkCodexRegistration() string {
	doc, existed, err := readCodexHooksFile()
	if err != nil {
		return err.Error()
	}
	if !existed {
		return fmt.Sprintf("%s is missing — run install --managed again", codexHooksPath())
	}
	hooks := hooksObject(doc)
	want, _ := managedHooksFor("codex", runtime.GOOS, companyDir())
	return missingEvents(want, func(event, cmd string) bool {
		groups, _ := hooks[event].([]any)
		for _, g := range groups {
			gm, _ := g.(map[string]any)
			hs, _ := gm["hooks"].([]any)
			for _, h := range hs {
				if m, _ := h.(map[string]any); m != nil && m["command"] == cmd {
					return true
				}
			}
		}
		return false
	})
}

// missingEvents lists the events whose expected command isn't registered.
func missingEvents(want map[string][]hookGroup, has func(event, cmd string) bool) string {
	var missing []string
	for event, groups := range want {
		for _, g := range groups {
			for _, h := range g.Hooks {
				if c, _ := h["command"].(string); !has(event, c) {
					missing = append(missing, event)
				}
			}
		}
	}
	if len(missing) == 0 {
		return ""
	}
	sort.Strings(missing)
	return "not registered for " + strings.Join(dedupe(missing), ", ") + " — run install --managed again"
}

func dedupe(s []string) []string {
	var out []string
	for i, x := range s {
		if i == 0 || x != s[i-1] {
			out = append(out, x)
		}
	}
	return out
}
