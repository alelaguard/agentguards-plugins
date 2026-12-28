package main

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func noTerminalAgents(t *testing.T) {
	t.Helper()
	old, apps := lookPath, macApps
	lookPath = func(string) (string, error) { return "", os.ErrNotExist }
	macApps = t.TempDir() // not the apps of the Mac this runs on
	t.Cleanup(func() { lookPath, macApps = old, apps })
}

func TestCodexInsideTheChatGPTApp(t *testing.T) {
	withHome(t)
	noTerminalAgents(t)
	mac := isMac
	t.Cleanup(func() { isMac = mac })
	p := filepath.Join(macApps, "ChatGPT.app", "Contents", "Resources", "codex-cli", "bin", "codex")
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	isMac = false
	if len(detectAgents()) != 0 {
		t.Fatal("a Mac path only")
	}
	isMac = true
	found := detectAgents()
	if len(found) != 1 || found[0].ID != "codex" {
		t.Fatalf("found %v", agentIDs(found))
	}
	if got, err := agentPath("codex"); err != nil || got != p {
		t.Fatalf("agentPath = %q, %v", got, err)
	}
	if note, next := desktopNote(found[0]); note != " (in the ChatGPT desktop app)" || !strings.Contains(next, "ChatGPT") {
		t.Fatalf("note %q, next %q", note, next)
	}
}

// putDesktopClaude adds the app's own copy the way the app lays it out.
func putDesktopClaude(t *testing.T, appData, version, hash, script string) string {
	t.Helper()
	name := []string{"claude"}
	switch runtime.GOOS {
	case "windows":
		name = []string{"claude.exe"}
	case "darwin":
		name = []string{"claude.app", "Contents", "MacOS", "claude"}
	}
	p := filepath.Join(append([]string{appData, "claude-code", version, hash}, name...)...)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func appData(t *testing.T) string {
	t.Helper()
	d, err := os.UserConfigDir()
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Join(d, "Claude")
}

func TestClaudeInsideTheDesktopAppIsFound(t *testing.T) {
	withHome(t)
	noTerminalAgents(t)
	if len(detectAgents()) != 0 || desktopClaudeWaiting() {
		t.Fatal("nothing is installed yet")
	}
	putDesktopClaude(t, appData(t), "2.1.99", "aaaaaaaaaaaa", "")
	newest := putDesktopClaude(t, appData(t), "2.1.309", "bbbbbbbbbbbb", "")
	putDesktopClaude(t, appData(t), "2.0.400", "cccccccccccc", "")

	found := detectAgents()
	if len(found) != 1 || found[0].ID != "claude-code" {
		t.Fatalf("found %v", agentIDs(found))
	}
	if p, err := agentPath("claude"); err != nil || p != newest {
		t.Fatalf("agentPath = %q, %v, want the newest version", p, err)
	}
	if picked, err := selectAgents("claude-code"); err != nil || len(picked) != 1 {
		t.Fatalf("--agents claude-code: %v, %v", picked, err)
	}
	if _, err := agentPath("codex"); err == nil {
		t.Fatal("there is no ChatGPT app here")
	}
}

func TestTheTerminalVersionComesFirst(t *testing.T) {
	withHome(t)
	putDesktopClaude(t, appData(t), "2.1.309", "bbbbbbbbbbbb", "")
	old := lookPath
	lookPath = func(name string) (string, error) { return "/usr/bin/" + name, nil }
	t.Cleanup(func() { lookPath = old })
	if p, _ := agentPath("claude"); p != "/usr/bin/claude" {
		t.Fatalf("agentPath = %q", p)
	}
	if note, _ := desktopNote(claudeAgent()); note != "" {
		t.Fatal("no desktop note when it is on PATH")
	}
}

func TestOlderAppsWithoutTheHashFolder(t *testing.T) {
	withHome(t)
	noTerminalAgents(t)
	want := putDesktopClaude(t, appData(t), "2.1.20", "", "")
	if p, _ := agentPath("claude"); p != want {
		t.Fatalf("agentPath = %q, want %q", p, want)
	}
}

func TestMacCopyInAFixedFolder(t *testing.T) {
	withHome(t)
	noTerminalAgents(t)
	p := filepath.Join(appData(t), "claude-code-fixed", "b", "claude.app", "Contents", "MacOS", "claude")
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	want := ""
	if runtime.GOOS == "darwin" {
		want = p
	}
	if got := desktopClaude(); got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	newest := putDesktopClaude(t, appData(t), "2.1.309", "bbbbbbbbbbbb", "")
	if got := desktopClaude(); got != newest {
		t.Fatalf("got %q, want the copy with a version, %q", got, newest)
	}
}

func TestAHalfFinishedDownloadIsNotUsed(t *testing.T) {
	withHome(t)
	noTerminalAgents(t)
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no executable bit")
	}
	old := putDesktopClaude(t, appData(t), "2.1.300", "aaaaaaaaaaaa", "")
	os.Chmod(putDesktopClaude(t, appData(t), "2.1.309", "bbbbbbbbbbbb", ""), 0o600)
	if p, _ := agentPath("claude"); p != old {
		t.Fatalf("agentPath = %q, want the version that can run", p)
	}
}

func TestWindowsPackageFolder(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows only")
	}
	home := withHome(t)
	noTerminalAgents(t)
	dir := filepath.Join(home, "AppData", "Local", "Packages", "Claude_abc123", "LocalCache", "Roaming", "Claude")
	want := putDesktopClaude(t, dir, "2.1.309", "bbbbbbbbbbbb", "")
	if p, _ := agentPath("claude"); p != want {
		t.Fatalf("agentPath = %q, want %q", p, want)
	}
}

func TestRunStartsTheDesktopCopy(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a shell script")
	}
	withHome(t)
	noTerminalAgents(t)
	putDesktopClaude(t, appData(t), "2.1.309", "bbbbbbbbbbbb", "#!/bin/sh\necho \"desktop $*\"\n")
	out, err := run("claude", "plugin", "list")
	if err != nil || strings.TrimSpace(out) != "desktop plugin list" {
		t.Fatalf("run = %q, %v", out, err)
	}
}

func TestInstallSaysWhatToDoWhenTheCodeTabWasNeverOpened(t *testing.T) {
	withHome(t)
	noTerminalAgents(t)
	t.Setenv("CLAUDE_CODE_REMOTE", "")
	var out bytes.Buffer
	err := cmdInstall([]string{"--yes"}, &out, strings.NewReader(""))
	if err == nil || !strings.Contains(err.Error(), "no supported coding agent") {
		t.Fatalf("without the app: %v", err)
	}
	if err := os.MkdirAll(appData(t), 0o700); err != nil {
		t.Fatal(err)
	}
	err = cmdInstall([]string{"--yes"}, &out, strings.NewReader(""))
	if err == nil || !strings.Contains(err.Error(), "Code tab was never opened") {
		t.Fatalf("with the app only: %v", err)
	}
}
