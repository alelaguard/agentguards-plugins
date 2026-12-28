package main

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// Tests never ask the Codex of the computer they run on.
func init() { codexHooks = func() ([]codexHook, error) { return trustedHooks("trusted"), nil } }

func trustedHooks(trust ...string) []codexHook {
	hooks := []codexHook{{PluginID: "someone-else@somewhere", Enabled: true, Trust: "untrusted"}}
	for _, s := range trust {
		hooks = append(hooks, codexHook{PluginID: codexPlugin, Enabled: true, Trust: s})
	}
	return hooks
}

func setCodexHooks(t *testing.T, hooks []codexHook, err error) {
	t.Helper()
	old := codexHooks
	codexHooks = func() ([]codexHook, error) { return hooks, err }
	t.Cleanup(func() { codexHooks = old })
}

func TestDoctorSaysWhenCodexDoesNotRunOurHooks(t *testing.T) {
	withHome(t)
	saveCredentials(Credentials{APIKey: goodKey})
	switchedOff := trustedHooks("trusted", "trusted")
	switchedOff[1].Enabled = false
	for name, c := range map[string]struct {
		hooks []codexHook
		err   error
		off   int
		says  string
	}{
		"not trusted":   {trustedHooks("untrusted", "untrusted"), nil, 2, "haven't trusted its hooks yet, so nothing is screened"},
		"changed since": {trustedHooks("trusted", "modified"), nil, 1, "1 of its 2 hooks"},
		"switched off":  {switchedOff, nil, 1, "1 of its 2 hooks"},
		"trusted":       {trustedHooks("trusted", "managed"), nil, 0, "its hooks are trusted"},
		"can't say":     {nil, errors.New("too old"), 0, "Couldn't see whether you trusted its hooks (too old)"},
		"none of ours":  {trustedHooks(), nil, 0, "Couldn't see whether you trusted its hooks"},
	} {
		t.Run(name, func(t *testing.T) {
			setCodexHooks(t, c.hooks, c.err)
			r := doctorJSON(t)
			if got := agentByID(r, "codex"); got.HooksOff != c.off || got.State != "enabled" {
				t.Fatalf("%+v", got)
			}
			if (r.Problems > 0) != (c.off > 0) {
				t.Fatalf("%d problems: %+v", r.Problems, r.Checks)
			}
			for _, check := range r.Checks {
				if strings.Contains(check.Message, c.says) && check.OK == (c.off == 0) {
					return
				}
			}
			t.Fatalf("nothing says %q: %+v", c.says, r.Checks)
		})
	}
}

func TestReadCodexHooks(t *testing.T) {
	before := `{"id":1,"result":{"userAgent":"x"}}` + "\n" + `{"method":"configWarning","params":{"id":2}}` + "\n" +
		`{"id":2,"method":"aQuestionFromCodex","params":{}}` + "\n"
	hooks, err := readCodexHooks(strings.NewReader(before +
		`{"id":2,"result":{"data":[{"cwd":"/x","hooks":[{"pluginId":"` + codexPlugin + `","enabled":true,"trustStatus":"untrusted"},{"pluginId":null,"enabled":true,"trustStatus":"trusted"}]}]}}`))
	if err != nil || len(hooks) != 2 || hooks[0] != (codexHook{codexPlugin, true, "untrusted"}) {
		t.Fatalf("%+v, %v", hooks, err)
	}
	for _, answer := range []string{`{"id":2,"error":{"code":-32600,"message":"unknown method"}}`, "", "not json"} {
		if _, err := readCodexHooks(strings.NewReader(before + answer)); err == nil {
			t.Fatalf("%q must count as unknown", answer)
		}
	}
}

func TestASilentCodexDoesNotHoldUpDoctor(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a shell script")
	}
	p := filepath.Join(t.TempDir(), "codex")
	// The sleep keeps the output open after the script itself was stopped.
	if err := os.WriteFile(p, []byte("#!/bin/sh\nsleep 30 &\nsleep 30\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	look, wait := lookPath, codexAnswerTime
	lookPath = func(string) (string, error) { return p, nil }
	codexAnswerTime = 300 * time.Millisecond
	t.Cleanup(func() { lookPath, codexAnswerTime = look, wait })
	start := time.Now()
	if _, err := askCodexHooks(); err == nil || !strings.Contains(err.Error(), "in time") {
		t.Fatalf("err = %v", err)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("took %v", d)
	}
}

func TestInstallOnlyClaimsWhatCodexRuns(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, `{}`) }))
	defer srv.Close()
	t.Setenv("AGENTGUARDS_URL", srv.URL)
	t.Setenv("AGENTGUARDS_PLUGIN_SOURCE", t.TempDir()) // nothing to download
	python := pythonWorks
	pythonWorks = func(string) bool { return true }
	t.Cleanup(func() { pythonWorks = python })
	for name, c := range map[string]struct {
		app, trusted bool
		says, not    string
	}{
		"in the app":      {true, false, "Settings → Hooks → AgentGuards", "✓ Done."},
		"in a terminal":   {false, false, "When Codex asks you to trust", "✓ Done."},
		"trusted earlier": {true, true, "✓ Done. AgentGuards now screens", "Trust all"},
	} {
		t.Run(name, func(t *testing.T) {
			withHome(t)
			noTerminalAgents(t)
			mac := isMac
			isMac = c.app
			t.Cleanup(func() { isMac = mac })
			if c.app {
				p := filepath.Join(macApps, "ChatGPT.app", "Contents", "Resources", "codex-cli", "bin", "codex")
				os.MkdirAll(filepath.Dir(p), 0o700)
				os.WriteFile(p, nil, 0o755)
			} else {
				lookPath = func(n string) (string, error) {
					if n == "codex" {
						return "/usr/bin/codex", nil
					}
					return "", os.ErrNotExist
				}
			}
			status := "untrusted"
			if c.trusted {
				status = "trusted"
			}
			setCodexHooks(t, trustedHooks(status, status), nil)
			(&fakeRunner{replies: map[string]string{
				"codex plugin marketplace list":          "agentguards-codex  /x",
				"codex plugin list -m agentguards-codex": codexPlugin + "  installed, enabled  9.9.9\n",
			}}).install(t)
			var out bytes.Buffer
			if err := cmdInstall([]string{"--yes", "--force", "--key", goodKey}, &out, strings.NewReader("")); err != nil {
				t.Fatalf("%v\n%s", err, out.String())
			}
			if s := out.String(); !strings.Contains(s, c.says) || strings.Contains(s, c.not) {
				t.Fatalf("want %q and not %q:\n%s", c.says, c.not, s)
			}
		})
	}
}

func TestCodexPluginListOnAnOlderCodex(t *testing.T) {
	old := run
	t.Cleanup(func() { run = old })
	run = func(name string, args ...string) (string, error) {
		if strings.Join(args, " ") == "plugin list" {
			return codexPlugin + "  installed, enabled  0.2.33\n", nil
		}
		return "error: unexpected argument '-m' found\n", errors.New("exit status 2")
	}
	if v := codexPluginVersion(); v != "0.2.33" {
		t.Fatalf("version %q", v)
	}
}
