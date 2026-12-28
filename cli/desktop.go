package main

import (
	"os"
	"path/filepath"
	"runtime"
)

// The Claude desktop app keeps its own copy of Claude Code for its Code tab. That copy
// reads the same ~/.claude as the one in a terminal, so people who only have the app can
// install the plugin with it. Layout read from the app itself (20.3155, 2026-12-26):
//
//	<app data>/claude-code/<version>/<12 hex>/claude (claude.exe on Windows,
//	claude.app/Contents/MacOS/claude on a Mac); older apps had no <12 hex> folder.
//
// On a Mac the app may also run it from claude-code-fixed/a or /b. Those have no version in
// their path, so they come last.

// The ChatGPT desktop app has Codex inside, with the same ~/.codex as the one in a terminal
// (read from the Mac app, 2026-12-27). Where it is on Windows has not been checked yet.

// desktopApps are the agents that also come inside a desktop app, by program name.
var desktopApps = map[string]struct {
	app, next string
	find      func() string
}{
	"claude": {"Claude", "Quit the Claude app completely and open it again. AgentGuards works in its Code tab, not in Chat or Cowork.", desktopClaude},
	"codex":  {"ChatGPT", "Quit the ChatGPT app completely and open it again. AgentGuards works in Codex, not in ordinary chats.", desktopCodex},
}

var macApps = "/Applications"

// agentPath is where an agent's program is: on PATH, else inside the desktop app.
func agentPath(name string) (string, error) {
	p, err := lookPath(name)
	if err != nil {
		if d, ok := desktopApps[name]; ok && d.find() != "" {
			return d.find(), nil
		}
	}
	return p, err
}

func desktopCodex() string {
	if !isMac {
		return ""
	}
	inApp := filepath.Join("ChatGPT.app", "Contents", "Resources", "codex-cli", "bin", "codex")
	home, _ := os.UserHomeDir()
	return firstRunnable([]string{filepath.Join(macApps, inApp), filepath.Join(home, "Applications", inApp)})
}

// claudeAppData is every folder the desktop app may keep its data in.
func claudeAppData() []string {
	var dirs []string
	if d, err := os.UserConfigDir(); err == nil {
		dirs = append(dirs, filepath.Join(d, "Claude"))
	}
	if local := os.Getenv("LOCALAPPDATA"); runtime.GOOS == "windows" && local != "" {
		// Installed as a Windows package: %APPDATA% is redirected here.
		packaged, _ := filepath.Glob(filepath.Join(local, "Packages", "Claude_*", "LocalCache", "Roaming", "Claude"))
		dirs = append(dirs, packaged...)
	}
	return dirs
}

// desktopClaude is the newest copy that can be started, or "".
func desktopClaude() string {
	names := []string{"claude"}
	switch runtime.GOOS {
	case "windows":
		names = []string{"claude.exe"}
	case "darwin":
		names = []string{filepath.Join("claude.app", "Contents", "MacOS", "claude"), "claude"}
	}
	best, bestVersion := "", ""
	for _, dir := range claudeAppData() {
		versions, _ := filepath.Glob(filepath.Join(dir, "claude-code", "[0-9]*"))
		for _, v := range versions {
			if best != "" && !versionLess(bestVersion, filepath.Base(v)) {
				continue
			}
			for _, name := range names {
				found, _ := filepath.Glob(filepath.Join(v, "*", name))
				if p := firstRunnable(append(found, filepath.Join(v, name))); p != "" {
					best, bestVersion = p, filepath.Base(v)
					break
				}
			}
		}
	}
	if best == "" && runtime.GOOS == "darwin" {
		for _, dir := range claudeAppData() {
			fixed, _ := filepath.Glob(filepath.Join(dir, "claude-code-fixed", "[ab]", names[0]))
			if p := firstRunnable(fixed); p != "" {
				return p
			}
		}
	}
	return best
}

func firstRunnable(paths []string) string {
	for _, p := range paths {
		st, err := os.Stat(p)
		if err == nil && st.Mode().IsRegular() && (runtime.GOOS == "windows" || st.Mode()&0o111 != 0) {
			return p
		}
	}
	return ""
}

// desktopClaudeWaiting: the app is installed and was opened, but it has not fetched its
// copy of Claude Code yet.
func desktopClaudeWaiting() bool {
	for _, dir := range claudeAppData() {
		if st, err := os.Stat(dir); err == nil && st.IsDir() {
			return desktopClaude() == ""
		}
	}
	return false
}

// desktopNote says so when an agent was only found inside its desktop app, and what to do
// there after an install.
func desktopNote(a *Agent) (note, next string) {
	d, ok := desktopApps[a.Binary]
	if _, err := lookPath(a.Binary); err == nil || !ok || d.find() == "" {
		return "", ""
	}
	return " (in the " + d.app + " desktop app)", d.next
}
