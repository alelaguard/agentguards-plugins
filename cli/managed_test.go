package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

// Built at runtime: key-shaped literals are what the secret scanner looks for.
var (
	installKey = "agi_" + strings.Repeat("0123456789abcdef", 2)
	laptopKey  = "ag_" + strings.Repeat("fedcba9876543210", 2)
)

// enrollAPI is the AgentGuards server: /v1/enroll and the read-only key check.
type enrollAPI struct {
	mu          sync.Mutex
	enrollCalls []map[string]string
	enrollCode  int
	enrollError string
	keyCode     int // /dashboard/checks status
}

func (f *enrollAPI) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		switch r.URL.Path {
		case "/v1/enroll":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			f.enrollCalls = append(f.enrollCalls, body)
			if f.enrollCode != 0 && f.enrollCode != 200 {
				w.WriteHeader(f.enrollCode)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": f.enrollError})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"api_key": laptopKey, "token_id": "t1",
				"key_name": "laptop: test", "device_id": "d1"})
		case "/dashboard/checks":
			code := f.keyCode
			if code == 0 {
				code = 200
			}
			w.WriteHeader(code)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(404)
		}
	})
}

// machine is a fake computer: every system path points into a temp folder.
type machine struct {
	root, company, claude, codex string
	api                          *enrollAPI
	url                          string
}

func newMachine(t *testing.T) *machine {
	t.Helper()
	withHome(t)
	root := t.TempDir()
	m := &machine{
		root:    root,
		company: filepath.Join(root, "opt", "agentguards"),
		claude:  filepath.Join(root, "etc", "claude-code"),
		codex:   filepath.Join(root, "etc", "codex"),
		api:     &enrollAPI{},
	}
	srv := httptest.NewTLSServer(m.api.handler(t))
	t.Cleanup(srv.Close)
	m.url = srv.URL

	saved := struct {
		company, claude, codex func() string
		admin                  func() bool
		policy                 func() (string, bool)
		mid                    func() (string, error)
		self                   func() error
		lock                   func(string) error
		perm                   func(string) string
		py                     func(string) bool
		http, key              *http.Client
		own                    func(string) error
		perms                  func([]string) []string
	}{companyDir, claudeManagedDir, codexSystemDir, isAdmin, claudeOtherPolicy, machineID,
		copySelf, lockDownWindowsDir, unsafePerm, pythonWorks, httpClient, keyClient, ownFolder, unsafePerms}
	t.Cleanup(func() {
		companyDir, claudeManagedDir, codexSystemDir = saved.company, saved.claude, saved.codex
		isAdmin, claudeOtherPolicy, machineID = saved.admin, saved.policy, saved.mid
		copySelf, lockDownWindowsDir, unsafePerm = saved.self, saved.lock, saved.perm
		ownFolder, unsafePerms = saved.own, saved.perms
		pythonWorks, httpClient, keyClient = saved.py, saved.http, saved.key
	})
	companyDir = func() string { return m.company }
	claudeManagedDir = func() string { return m.claude }
	codexSystemDir = func() string { return m.codex }
	isAdmin = func() bool { return true }
	claudeOtherPolicy = func() (string, bool) { return "", false }
	machineID = func() (string, error) { return strings.Repeat("ab", 32), nil }
	copySelf = func() error { return nil }
	lockDownWindowsDir = func(string) error { return nil }
	unsafePerm = func(string) string { return "" }                           // temp files are ours, not root's
	ownFolder = func(d string) error { _, err := mkdirOwned(d); return err } // no chown as non-root
	unsafePerms = func(paths []string) []string {                            // Unix rules through unsafePerm, on every OS
		var bad []string
		for _, p := range paths {
			if msg := unsafePerm(p); msg != "" {
				bad = append(bad, msg)
			}
		}
		return bad
	}
	pythonWorks = func(string) bool { return true }
	// The test server's certificate, and (for keyClient) still no redirects.
	httpClient = srv.Client()
	kc := *srv.Client()
	kc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	keyClient = &kc
	return m
}

func (m *machine) install(t *testing.T, extra ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	args := append([]string{"--managed", "--url", m.url}, extra...)
	err := cmdInstallManaged(args, &out)
	return out.String(), err
}

func readJSONFile(t *testing.T, path string) map[string]any {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var v map[string]any
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return v
}

func commandsIn(hooksObj any) map[string][]string {
	out := map[string][]string{}
	hm, _ := hooksObj.(map[string]any)
	for event, v := range hm {
		groups, _ := v.([]any)
		for _, g := range groups {
			gm, _ := g.(map[string]any)
			hs, _ := gm["hooks"].([]any)
			for _, h := range hs {
				c, _ := h.(map[string]any)["command"].(string)
				out[event] = append(out[event], c)
			}
		}
	}
	return out
}

// --- the bundled scripts ----------------------------------------------------------------

func TestManagedHooksMatchThePlugins(t *testing.T) {
	for _, a := range managedAgents {
		files := append([]string{"hooks.json"}, a.Scripts...)
		for _, name := range files {
			src := filepath.Join("..", a.Dir, "scripts", name)
			if name == "hooks.json" {
				src = filepath.Join("..", a.Dir, "hooks", "hooks.json")
			}
			want, err := os.ReadFile(src)
			if err != nil {
				t.Fatal(err)
			}
			got, err := managedHooks.ReadFile("managedhooks/" + a.Dir + "/" + name)
			if err != nil || !bytes.Equal(got, want) {
				t.Errorf("managedhooks/%s/%s differs from %s: run cli/sync-managed-hooks.sh", a.Dir, name, src)
			}
		}
	}
}

// --- install ----------------------------------------------------------------------------

func TestManagedInstallEnrollsAndRegistersBothAgents(t *testing.T) {
	m := newMachine(t)
	out, err := m.install(t, "--install-key", installKey)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if len(m.api.enrollCalls) != 1 {
		t.Fatalf("enroll calls = %d", len(m.api.enrollCalls))
	}
	call := m.api.enrollCalls[0]
	if call["install_key"] != installKey || call["machine_id"] != strings.Repeat("ab", 32) ||
		call["os"] != runtime.GOOS || call["hostname"] == "" {
		t.Fatalf("enroll body = %v", call)
	}

	cfg := readJSONFile(t, filepath.Join(m.company, "config.json"))
	if cfg["api_key"] != laptopKey || cfg["url"] != m.url {
		t.Fatalf("config = %v", cfg)
	}
	if agents, _ := cfg["agents"].([]any); len(agents) != 2 || agents[0] != "claude-code" || agents[1] != "codex" {
		t.Fatalf("agents = %v", cfg["agents"])
	}
	if c, err := readCompanyConfig(); err != nil || c.APIKey != laptopKey {
		t.Fatalf("the hooks' rules reject our own config: %v", err)
	}

	for _, a := range managedAgents {
		for _, s := range a.Scripts {
			st, err := os.Stat(filepath.Join(m.company, a.Dir, s))
			if err != nil {
				t.Fatal(err)
			}
			if runtime.GOOS != "windows" {
				want := os.FileMode(0o644)
				if strings.HasSuffix(s, ".sh") {
					want = 0o755
				}
				if st.Mode().Perm() != want {
					t.Errorf("%s mode = %v, want %v", s, st.Mode().Perm(), want)
				}
			}
		}
	}

	// Claude Code: the four guardrail events, pointing at the company copy; no usage events.
	cl := commandsIn(readJSONFile(t, filepath.Join(m.claude, "managed-settings.d", "50-agentguards.json"))["hooks"])
	if len(cl) != 4 || len(cl["UserPromptSubmit"]) != 1 || len(cl["PreToolUse"]) != 1 || len(cl["PostToolUse"]) != 1 ||
		len(cl["PostToolUseFailure"]) != 1 {
		t.Fatalf("claude hooks = %v", cl)
	}
	for _, cmds := range cl {
		for _, c := range cmds {
			if !strings.Contains(c, m.company) || strings.Contains(c, "UsageTick") {
				t.Errorf("claude command %q", c)
			}
		}
	}

	// Codex: the plugin's four events, and hooks pinned on.
	cx := commandsIn(readJSONFile(t, filepath.Join(m.codex, "hooks.json"))["hooks"])
	script := filepath.Join(m.company, "codex", "run-hook.sh")
	if runtime.GOOS == "windows" {
		script = filepath.Join(m.company, "codex", "agentguards_codex_hook.ps1")
	}
	for _, e := range []string{"UserPromptSubmit", "PreToolUse", "PostToolUse", "PermissionRequest"} {
		if len(cx[e]) != 1 || !strings.Contains(cx[e][0], script) {
			t.Errorf("codex %s = %v", e, cx[e])
		}
	}
	req, _ := os.ReadFile(filepath.Join(m.codex, "requirements.toml"))
	if !strings.HasPrefix(string(req), requirementsHeader) || !strings.Contains(string(req), "[features]\nhooks = true") {
		t.Fatalf("requirements.toml = %q", req)
	}
	if strings.Contains(string(req), "allow_managed_hooks_only") {
		t.Fatal("allow_managed_hooks_only must be opt-in")
	}
}

func TestManagedInstallNeverStoresTheInstallKey(t *testing.T) {
	m := newMachine(t)
	if out, err := m.install(t, "--install-key", installKey); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, dir := range []string{m.company, m.claude, m.codex} {
		_ = filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
			if err == nil && !info.IsDir() {
				if b, _ := os.ReadFile(p); bytes.Contains(b, []byte("agi_")) {
					t.Errorf("%s contains the install key", p)
				}
			}
			return nil
		})
	}
}

func TestManagedInstallKeyFromTheEnvironment(t *testing.T) {
	m := newMachine(t)
	t.Setenv(installKeyEnv, installKey)
	if out, err := m.install(t); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if len(m.api.enrollCalls) != 1 || m.api.enrollCalls[0]["install_key"] != installKey {
		t.Fatalf("enroll calls = %v", m.api.enrollCalls)
	}
}

func TestManagedReinstallKeepsAWorkingKey(t *testing.T) {
	m := newMachine(t)
	if _, err := m.install(t, "--install-key", installKey); err != nil {
		t.Fatal(err)
	}
	// IT pushes the package again (e.g. a new version): no new key, no install key needed.
	out, err := m.install(t)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if len(m.api.enrollCalls) != 1 || !strings.Contains(out, "already enrolled") {
		t.Fatalf("enroll calls = %d\n%s", len(m.api.enrollCalls), out)
	}
	// Twice installed: still exactly one AgentGuards entry per event.
	cx := commandsIn(readJSONFile(t, filepath.Join(m.codex, "hooks.json"))["hooks"])
	if len(cx["PreToolUse"]) != 1 {
		t.Fatalf("codex PreToolUse = %v", cx["PreToolUse"])
	}
	// --re-enroll asks for a new key anyway.
	if _, err := m.install(t, "--install-key", installKey, "--re-enroll"); err != nil || len(m.api.enrollCalls) != 2 {
		t.Fatalf("re-enroll: %v, calls %d", err, len(m.api.enrollCalls))
	}
}

// A key in a config.json a non-admin could have written may be that user's own: reused,
// every user's prompts would go to their account. It is never reused.
func TestManagedNeverReusesAKeyNonAdminsCouldHaveWritten(t *testing.T) {
	m := newMachine(t)
	if _, err := m.install(t, "--install-key", installKey); err != nil {
		t.Fatal(err)
	}
	planted := "ag_" + strings.Repeat("u", 32)
	cfg := readJSONFile(t, filepath.Join(m.company, "config.json"))
	cfg["api_key"] = planted
	b, _ := json.Marshal(cfg)
	if err := os.WriteFile(filepath.Join(m.company, "config.json"), b, 0o644); err != nil {
		t.Fatal(err)
	}
	unsafePerm = func(p string) string {
		if p == filepath.Join(m.company, "config.json") {
			return p + " can be changed by non-admin users"
		}
		return ""
	}
	out, err := m.install(t)
	if err == nil || !strings.Contains(err.Error(), "install key") || !strings.Contains(out, "Not reusing") {
		t.Fatalf("without an install key: %v\n%s", err, out)
	}
	if _, err := m.install(t, "--install-key", installKey); err != nil {
		t.Fatal(err)
	}
	if got := readJSONFile(t, filepath.Join(m.company, "config.json"))["api_key"]; got != laptopKey {
		t.Fatalf("api_key = %v, want a freshly enrolled key", got)
	}
}

// Nothing but our scripts stays in a scripts folder, and a link there is replaced, not
// followed: Python imports modules from the hook's own folder first.
func TestManagedScriptsFolderHoldsOnlyOurScripts(t *testing.T) {
	m := newMachine(t)
	claudeDir := filepath.Join(m.company, "claude")
	if err := os.MkdirAll(filepath.Join(claudeDir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"json.py", "sub/x.py", "agentguards_hook.py"} {
		if err := os.WriteFile(filepath.Join(claudeDir, f), []byte("planted"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	elsewhere := filepath.Join(m.root, "elsewhere")
	if err := os.MkdirAll(elsewhere, 0o755); err != nil {
		t.Fatal(err)
	}
	linked := runtime.GOOS != "windows"
	if linked {
		if err := os.MkdirAll(m.company, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(elsewhere, filepath.Join(m.company, "codex")); err != nil {
			t.Fatal(err)
		}
	}
	if out, err := m.install(t, "--install-key", installKey); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, f := range []string{"json.py", "sub"} {
		if _, err := os.Lstat(filepath.Join(claudeDir, f)); !os.IsNotExist(err) {
			t.Errorf("%s survived the install", f)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(claudeDir, "agentguards_hook.py")); string(b) == "planted" {
		t.Error("the planted agentguards_hook.py was kept")
	}
	if linked {
		fi, err := os.Lstat(filepath.Join(m.company, "codex"))
		if err != nil || !fi.IsDir() {
			t.Fatalf("codex folder is still a link: %v %v", fi, err)
		}
		if entries, _ := os.ReadDir(elsewhere); len(entries) != 0 {
			t.Fatalf("scripts were written through the link into %s", elsewhere)
		}
	}
}

func TestManagedReinstallEnrollsAgainWhenTheKeyWasRevoked(t *testing.T) {
	m := newMachine(t)
	if _, err := m.install(t, "--install-key", installKey); err != nil {
		t.Fatal(err)
	}
	m.api.keyCode = 401 // the laptop was removed on the dashboard
	if _, err := m.install(t); err == nil || !strings.Contains(err.Error(), "install key") {
		t.Fatalf("without an install key: %v", err)
	}
	m.api.keyCode = 0
	if _, err := m.install(t, "--install-key", installKey); err != nil {
		t.Fatal(err)
	}
}

func TestManagedEnrollFailureChangesNothing(t *testing.T) {
	cases := map[string]struct {
		code int
		want string
	}{
		"seat_limit_reached":  {409, "all seats are in use"},
		"install_key_expired": {401, "expired"},
		"invalid_install_key": {401, "not accepted"},
		"plan_not_eligible":   {403, "Team plan"},
		"rate_limited":        {429, "try again"},
	}
	for code, c := range cases {
		t.Run(code, func(t *testing.T) {
			m := newMachine(t)
			m.api.enrollCode, m.api.enrollError = c.code, code
			_, err := m.install(t, "--install-key", installKey)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want %q", err, c.want)
			}
			for _, p := range []string{m.company, m.claude, m.codex} {
				if _, err := os.Stat(p); !os.IsNotExist(err) {
					t.Errorf("%s was created", p)
				}
			}
		})
	}
}

func TestManagedInstallRefusals(t *testing.T) {
	m := newMachine(t)
	if _, err := m.install(t); err == nil || !strings.Contains(err.Error(), "install key") {
		t.Fatalf("no key: %v", err)
	}
	if _, err := m.install(t, "--install-key", "agi_short"); err == nil {
		t.Fatal("malformed install key accepted")
	}
	if _, err := m.install(t, "--install-key", installKey, "--agents", "gemini"); err == nil {
		t.Fatal("unknown agent accepted")
	}
	var out bytes.Buffer
	if err := cmdInstallManaged([]string{"--managed", "--url", "http://plain.example", "--install-key", installKey}, &out); err == nil {
		t.Fatal("http:// accepted: the hooks would ignore that config")
	}
	isAdmin = func() bool { return false }
	if _, err := m.install(t, "--install-key", installKey); err == nil || !strings.Contains(err.Error(), "must run as") {
		t.Fatalf("non-admin: %v", err)
	}
	if len(m.api.enrollCalls) != 0 {
		t.Fatal("refusals must not enroll")
	}
}

func TestManagedInstallWithAKey(t *testing.T) {
	m := newMachine(t)
	if out, err := m.install(t, "--key", goodKey); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if c, _ := readCompanyConfig(); c == nil || c.APIKey != goodKey || len(m.api.enrollCalls) != 0 {
		t.Fatalf("config = %+v, enroll calls %d", c, len(m.api.enrollCalls))
	}
	m.api.keyCode = 401
	if _, err := m.install(t, "--key", goodKey); err == nil {
		t.Fatal("a rejected --key was accepted")
	}
}

func TestManagedCodexKeepsTheCompanysOwnHooks(t *testing.T) {
	m := newMachine(t)
	if err := os.MkdirAll(m.codex, 0o755); err != nil {
		t.Fatal(err)
	}
	theirs := `{"description": "ACME policy", "hooks": {"PreToolUse": [{"matcher": "^Bash$", "hooks": [` +
		`{"type": "command", "command": "/usr/local/bin/acme-check", "timeout": 5, "acmeField": 1}]}],` +
		`"SessionStart": [{"hooks": [{"type": "command", "command": "/usr/local/bin/acme-start"}]}]}}`
	hooksPath := filepath.Join(m.codex, "hooks.json")
	if err := os.WriteFile(hooksPath, []byte(theirs), 0o644); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if out, err := m.install(t, "--install-key", installKey); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
	}
	doc := readJSONFile(t, hooksPath)
	cx := commandsIn(doc["hooks"])
	if doc["description"] != "ACME policy" || len(cx["SessionStart"]) != 1 || len(cx["PreToolUse"]) != 2 ||
		cx["PreToolUse"][0] != "/usr/local/bin/acme-check" {
		t.Fatalf("after install: %v", doc)
	}
	if !strings.Contains(string(mustRead(t, hooksPath)), `"acmeField": 1`) {
		t.Fatal("unknown fields of the company's hooks were dropped")
	}
	if b := mustRead(t, hooksPath+codexBackupSuffix); string(b) != theirs {
		t.Fatalf("backup = %s", b)
	}

	var out bytes.Buffer
	if err := cmdUninstallManaged([]string{"--managed"}, &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	doc = readJSONFile(t, hooksPath)
	cx = commandsIn(doc["hooks"])
	if len(cx["PreToolUse"]) != 1 || len(cx["SessionStart"]) != 1 || len(cx["UserPromptSubmit"]) != 0 {
		t.Fatalf("after uninstall: %v", doc)
	}
	if _, err := os.Stat(hooksPath + codexBackupSuffix); !os.IsNotExist(err) {
		t.Fatal("backup left behind")
	}
}

func TestManagedUninstallKeepsACodexFileTheCompanyHadBefore(t *testing.T) {
	m := newMachine(t)
	_ = os.MkdirAll(m.codex, 0o755)
	hooksPath := filepath.Join(m.codex, "hooks.json")
	_ = os.WriteFile(hooksPath, []byte(`{"description": "ACME"}`), 0o644)
	if _, err := m.install(t, "--install-key", installKey); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := cmdUninstallManaged([]string{"--managed"}, &out); err != nil {
		t.Fatal(err)
	}
	doc := readJSONFile(t, hooksPath)
	if doc["description"] != "ACME" || len(commandsIn(doc["hooks"])) != 0 {
		t.Fatalf("after uninstall: %v", doc)
	}
}

func TestManagedCodexRefusesABrokenHooksFile(t *testing.T) {
	m := newMachine(t)
	_ = os.MkdirAll(m.codex, 0o755)
	hooksPath := filepath.Join(m.codex, "hooks.json")
	_ = os.WriteFile(hooksPath, []byte("{not json"), 0o644)
	_, err := m.install(t, "--install-key", installKey)
	if err == nil || !strings.Contains(err.Error(), "incomplete") {
		t.Fatalf("err = %v", err)
	}
	if string(mustRead(t, hooksPath)) != "{not json" {
		t.Fatal("the company's broken file was overwritten")
	}
}

func TestManagedLeavesTheCompanysRequirementsAlone(t *testing.T) {
	m := newMachine(t)
	_ = os.MkdirAll(m.codex, 0o755)
	reqPath := filepath.Join(m.codex, "requirements.toml")
	theirs := "[features]\nweb_search = false\n"
	_ = os.WriteFile(reqPath, []byte(theirs), 0o644)
	// Their file doesn't keep hooks on: a user could switch ours off, so it's a problem.
	out, err := m.install(t, "--install-key", installKey, "--only-managed-hooks")
	if err == nil || !strings.Contains(out, "hooks = true") || !strings.Contains(out, "allow_managed_hooks_only = true") {
		t.Fatalf("no problem/advice for IT: %v\n%s", err, out)
	}
	if string(mustRead(t, reqPath)) != theirs {
		t.Fatal("the company's requirements.toml was changed")
	}
	if out, err := doctorManaged(t, "--offline"); err == nil || !strings.Contains(out, "doesn't keep hooks on") {
		t.Fatalf("doctor: %v\n%s", err, out)
	}
	// Once IT adds the pin, both pass (and their file is still never rewritten).
	theirs = "[features]\nweb_search = false\nhooks = true\n"
	_ = os.WriteFile(reqPath, []byte(theirs), 0o644)
	if out, err := m.install(t); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if out, err := doctorManaged(t, "--offline"); err != nil {
		t.Fatalf("doctor: %v\n%s", err, out)
	}
	if string(mustRead(t, reqPath)) != theirs {
		t.Fatal("the company's requirements.toml was changed")
	}
	var u bytes.Buffer
	if err := cmdUninstallManaged([]string{"--managed"}, &u); err != nil {
		t.Fatal(err)
	}
	if string(mustRead(t, reqPath)) != theirs {
		t.Fatal("uninstall removed the company's requirements.toml")
	}
}

func TestManagedOnlyManagedHooksIsOptIn(t *testing.T) {
	m := newMachine(t)
	if out, err := m.install(t, "--install-key", installKey, "--only-managed-hooks"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	cl := readJSONFile(t, filepath.Join(m.claude, "managed-settings.d", "50-agentguards.json"))
	if cl["allowManagedHooksOnly"] != true {
		t.Fatalf("claude = %v", cl)
	}
	req := string(mustRead(t, filepath.Join(m.codex, "requirements.toml")))
	if !strings.Contains(req, "allow_managed_hooks_only = true\n") ||
		strings.Index(req, "allow_managed_hooks_only") > strings.Index(req, "[features]") {
		t.Fatalf("requirements.toml = %q (top-level keys must come before tables)", req)
	}
	// Re-running without the flag turns it off again (our file, rewritten).
	if _, err := m.install(t); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(mustRead(t, filepath.Join(m.codex, "requirements.toml"))), "allow_managed") ||
		readJSONFile(t, filepath.Join(m.claude, "managed-settings.d", "50-agentguards.json"))["allowManagedHooksOnly"] != nil {
		t.Fatal("--only-managed-hooks stuck after a run without it")
	}
}

func TestManagedFewerAgentsRemovesTheOther(t *testing.T) {
	m := newMachine(t)
	if _, err := m.install(t, "--install-key", installKey); err != nil {
		t.Fatal(err)
	}
	if out, err := m.install(t, "--agents", "codex"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(m.claude, "managed-settings.d", "50-agentguards.json")); !os.IsNotExist(err) {
		t.Fatal("claude registration left behind")
	}
	if _, err := os.Stat(filepath.Join(m.company, "claude")); !os.IsNotExist(err) {
		t.Fatal("claude scripts left behind")
	}
	if c, _ := readCompanyConfig(); c == nil || len(c.Agents) != 1 || c.Agents[0] != "codex" {
		t.Fatalf("config = %+v", c)
	}
}

func TestManagedClaudeShadowedByAnotherPolicy(t *testing.T) {
	m := newMachine(t)
	claudeOtherPolicy = func() (string, bool) { return "the MDM profile com.anthropic.claudecode", false }
	out, err := m.install(t, "--install-key", installKey)
	if err == nil || !strings.Contains(out, "managedSourcesBehavior") {
		t.Fatalf("err = %v\n%s", err, out)
	}
	// Everything is still written, so adding "merge" to the profile is enough to fix it.
	if _, err := os.Stat(filepath.Join(m.claude, "managed-settings.d", "50-agentguards.json")); err != nil {
		t.Fatal(err)
	}
	var d bytes.Buffer
	if err := cmdDoctorManaged([]string{"--managed"}, &d); err == nil {
		t.Fatalf("doctor passed while Claude Code ignores the file:\n%s", d.String())
	}
	claudeOtherPolicy = func() (string, bool) { return "the MDM profile com.anthropic.claudecode", true }
	if out, err := m.install(t); err != nil {
		t.Fatalf("with merge: %v\n%s", err, out)
	}
}

// --- uninstall --------------------------------------------------------------------------

func TestManagedUninstallRemovesEverythingItAdded(t *testing.T) {
	m := newMachine(t)
	if _, err := m.install(t, "--install-key", installKey); err != nil {
		t.Fatal(err)
	}
	// IT pushes the package again: our own hooks.json must not be backed up as the
	// company's, or uninstall would keep it.
	if out, err := m.install(t); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(m.codex, "hooks.json"+codexBackupSuffix)); !os.IsNotExist(err) {
		t.Fatal("a re-install backed up our own hooks.json")
	}
	var out bytes.Buffer
	if err := cmdUninstallManaged([]string{"--managed"}, &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	for _, p := range []string{
		m.company,
		filepath.Join(m.claude, "managed-settings.d", "50-agentguards.json"),
		filepath.Join(m.codex, "hooks.json"),
		filepath.Join(m.codex, "requirements.toml"),
	} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("%s left behind", p)
		}
	}
	if !strings.Contains(out.String(), "Laptops page") {
		t.Fatalf("no seat advice:\n%s", out.String())
	}
	// Nothing installed: uninstalling again is fine.
	if err := cmdUninstallManaged([]string{"--managed"}, &out); err != nil {
		t.Fatal(err)
	}
	isAdmin = func() bool { return false }
	if err := cmdUninstallManaged([]string{"--managed"}, &out); err == nil {
		t.Fatal("non-admin uninstall allowed")
	}
}

// --- doctor --managed -------------------------------------------------------------------

func doctorManaged(t *testing.T, extra ...string) (string, error) {
	var out bytes.Buffer
	err := cmdDoctorManaged(append([]string{"--managed"}, extra...), &out)
	return out.String(), err
}

func TestManagedDoctor(t *testing.T) {
	m := newMachine(t)
	if out, err := doctorManaged(t); err == nil || !strings.Contains(out, "not installed") {
		t.Fatalf("before install: %v\n%s", err, out)
	}
	if _, err := m.install(t, "--install-key", installKey); err != nil {
		t.Fatal(err)
	}
	out, err := doctorManaged(t)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if strings.Contains(out, laptopKey) {
		t.Fatal("doctor printed the key")
	}

	// A changed script, a missing registration, a rejected key: each is a failure.
	script := filepath.Join(m.company, "codex", "agentguards_codex_hook.py")
	orig := mustRead(t, script)
	_ = os.WriteFile(script, append(orig, '#'), 0o644)
	if out, err := doctorManaged(t); err == nil || !strings.Contains(out, "differ") {
		t.Fatalf("changed script: %v\n%s", err, out)
	}
	_ = os.WriteFile(script, orig, 0o644)

	dropIn := filepath.Join(m.claude, "managed-settings.d", "50-agentguards.json")
	_ = os.Rename(dropIn, dropIn+".off")
	if out, err := doctorManaged(t); err == nil || !strings.Contains(out, "missing") {
		t.Fatalf("missing registration: %v\n%s", err, out)
	}
	_ = os.Rename(dropIn+".off", dropIn)

	hooksPath := filepath.Join(m.codex, "hooks.json")
	_ = os.WriteFile(hooksPath, []byte(`{"hooks": {}}`), 0o644)
	if out, err := doctorManaged(t); err == nil || !strings.Contains(out, "not registered") {
		t.Fatalf("codex entries gone: %v\n%s", err, out)
	}
	if _, err := m.install(t); err != nil {
		t.Fatal(err)
	}

	m.api.keyCode = 401
	if out, err := doctorManaged(t); err == nil || !strings.Contains(out, "rejected") {
		t.Fatalf("rejected key: %v\n%s", err, out)
	}
	// Offline: not a failure (Intune runs this on laptops that may be offline).
	if out, err := doctorManaged(t, "--offline"); err != nil {
		t.Fatalf("offline: %v\n%s", err, out)
	}
}

func TestUnsafePermIsReported(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix modes")
	}
	f := filepath.Join(t.TempDir(), "x")
	_ = os.WriteFile(f, nil, 0o644)
	_ = os.Chmod(f, 0o666)
	saved := unsafePerm
	defer func() { unsafePerm = saved }()
	if msg := saved(f); !strings.Contains(msg, "non-admin") {
		t.Fatalf("world-writable: %q", msg)
	}
	_ = os.Chmod(f, 0o644)
	if os.Geteuid() != 0 {
		if msg := saved(f); !strings.Contains(msg, "not root") {
			t.Fatalf("not root-owned: %q", msg)
		}
	}
}

// --- commands ---------------------------------------------------------------------------

func TestManagedCommandsPerOS(t *testing.T) {
	c := claudeCommand("darwin", "/Library/Application Support/AgentGuards", "PreToolUse")
	if c != "'/Library/Application Support/AgentGuards/claude/run-hook.sh' PreToolUse" {
		t.Fatalf("darwin claude = %s", c)
	}
	w := claudeCommand("windows", `C:\Program Files\AgentGuards`, "PreToolUse")
	if w != `powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "C:\Program Files\AgentGuards\claude\agentguards_hook.ps1" PreToolUse; exit $LASTEXITCODE` {
		t.Fatalf("windows claude = %s", w)
	}
	cmd, cw := codexCommand("linux", "/opt/agentguards", "PermissionRequest")
	if cmd != "sh '/opt/agentguards/codex/run-hook.sh' PermissionRequest" || cw != "" {
		t.Fatalf("linux codex = %s | %s", cmd, cw)
	}
	cmd, cw = codexCommand("windows", `C:\Program Files\AgentGuards`, "PreToolUse")
	if cw != `powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "C:\Program Files\AgentGuards\codex\agentguards_codex_hook.ps1" PreToolUse` || cmd != cw {
		t.Fatalf("windows codex = %s | %s", cmd, cw)
	}
	if shQuote("/a b/it's") != `'/a b/it'\''s'` {
		t.Fatal(shQuote("/a b/it's"))
	}
}

func TestManagedHooksKeepThePluginsMatchersAndTimeouts(t *testing.T) {
	plugin, _ := pluginHooks("claude")
	managed, err := managedHooksFor("claude", "linux", "/opt/agentguards")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range []string{"UserPromptSubmit", "PreToolUse", "PostToolUse"} {
		if managed[e][0].Matcher != plugin[e][0].Matcher {
			t.Errorf("%s matcher %q != plugin %q", e, managed[e][0].Matcher, plugin[e][0].Matcher)
		}
	}
	if managed["PreToolUse"][0].Hooks[0]["timeout"] != plugin["PreToolUse"][0].Hooks[0]["timeout"] {
		t.Error("PreToolUse timeout not kept")
	}
	if _, ok := managed["Stop"]; ok {
		t.Error("usage events must not be registered")
	}
	codex, _ := managedHooksFor("codex", "linux", "/opt/agentguards")
	if codex["PreToolUse"][0].Hooks[0]["statusMessage"] != "Authorizing command with AgentGuards" {
		t.Errorf("codex statusMessage = %v", codex["PreToolUse"][0].Hooks[0]["statusMessage"])
	}
}

func TestRegSettingsMerge(t *testing.T) {
	out := "\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\ClaudeCode\r\n    Settings    REG_SZ    {\"managedSourcesBehavior\": \"merge\", \"x\": 1}\r\n"
	if !regSettingsMerge(out) {
		t.Fatal("merge not read")
	}
	if regSettingsMerge(strings.Replace(out, "merge", "first-wins", 1)) || regSettingsMerge("") {
		t.Fatal("non-merge read as merge")
	}
}

func TestHasManagedFlag(t *testing.T) {
	if !hasManagedFlag([]string{"--install-key", "x", "--managed"}) || hasManagedFlag([]string{"--yes"}) {
		t.Fatal("hasManagedFlag")
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestWindowsPermissionCheckDropsPSModulePath(t *testing.T) {
	got := withoutPSModulePath([]string{"PATH=/bin", "PSModulePath=C:\\pwsh7\\Modules", "psmodulepath=x", "PSModulePathX=keep"})
	want := []string{"PATH=/bin", "PSModulePathX=keep"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("got %q, want %q", got, want)
	}
}
