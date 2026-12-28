package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// bareMac is a home on a Mac without Apple's tools: git and python3 are placeholders.
func bareMac(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("AGENTGUARDS_PLUGIN_SOURCE", "")
	mac, tools, look, get := isMac, appleToolsInstalled, lookPath, download
	t.Cleanup(func() { isMac, appleToolsInstalled, lookPath, download = mac, tools, look, get })
	isMac = true
	appleToolsInstalled = func() bool { return false }
	lookPath = func(name string) (string, error) { return filepath.FromSlash("/usr/bin/" + name), nil }
	download = func(url string, _ int64) ([]byte, error) { return nil, errors.New("unexpected download of " + url) }
}

type entry struct {
	tar.Header
	body string
}

func archive(t *testing.T, entries ...entry) []byte {
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		e.Size = int64(len(e.body))
		if err := tw.WriteHeader(&e.Header); err != nil {
			t.Fatal(err)
		}
		tw.Write([]byte(e.body))
	}
	tw.Close()
	gz.Close()
	return b.Bytes()
}

func file(name, body string, mode int64) entry {
	return entry{tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: mode}, body}
}

func link(name, to string) entry {
	return entry{tar.Header{Name: name, Typeflag: tar.TypeSymlink, Linkname: to}, ""}
}

func pluginRepoArchive(t *testing.T) []byte {
	return archive(t,
		entry{tar.Header{Name: "repo-main/", Typeflag: tar.TypeDir, Mode: 0o755}, ""},
		file("repo-main/.claude-plugin/marketplace.json", `{"name":"agentguards"}`, 0o644),
		file("repo-main/.agents/plugins/marketplace.json", `{"name":"agentguards-codex","plugins":[{"name":"agentguards-codex","source":{"source":"git-subdir","url":"https://github.com/x/y.git"}}]}`, 0o644),
		file("repo-main/claude/scripts/run-hook.sh", "#!/bin/sh\n", 0o755),
		file("repo-main/codex/scripts/run-hook.sh", "#!/bin/sh\n", 0o755),
	)
}

func TestApplePlaceholdersDontCount(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Mac paths")
	}
	bareMac(t)
	if gitWorks() || pythonWorks("python3") || !needsOwnPlugins() {
		t.Fatal("placeholders must not count as Git or Python")
	}
	_, built := pythonBuilds[runtime.GOARCH]
	if needsOwnPython() != built {
		t.Fatal("must bring its own Python where we have one")
	}
	appleToolsInstalled = func() bool { return true }
	if !gitWorks() || needsOwnPlugins() {
		t.Fatal("with Apple's tools installed, their Git is real")
	}
}

func TestPluginsWithoutGit(t *testing.T) {
	bareMac(t)
	lookPath = func(string) (string, error) { return "", os.ErrNotExist }
	var urls []string
	download = func(url string, _ int64) ([]byte, error) {
		urls = append(urls, url)
		return pluginRepoArchive(t), nil
	}
	for range 2 { // a second run replaces the first copy
		if err := fetchOwnPlugins(); err != nil {
			t.Fatal(err)
		}
	}
	if len(urls) != 2 || !strings.HasPrefix(urls[0], "https://codeload.github.com/"+pluginRepo+"/") {
		t.Fatalf("downloaded from %v", urls)
	}
	if src, ok := pluginSource(); !ok || src != ownDir("plugins") {
		t.Fatalf("agents must install from our copy, got %q", src)
	}
	st, err := os.Stat(filepath.Join(ownDir("plugins"), "claude", "scripts", "run-hook.sh"))
	if err != nil || (runtime.GOOS != "windows" && st.Mode()&0o100 == 0) {
		t.Fatalf("run-hook.sh must stay executable: %v %v", st, err)
	}
	b, _ := os.ReadFile(filepath.Join(ownDir("plugins"), ".agents", "plugins", "marketplace.json"))
	if strings.Contains(string(b), "github.com") || !strings.Contains(string(b), `"./codex"`) {
		t.Fatalf("Codex would still need Git:\n%s", b)
	}
	if left, _ := os.ReadDir(filepath.Dir(ownDir("plugins"))); len(left) != 1 {
		t.Fatalf("left something behind: %v", left)
	}
}

func TestAFailedDownloadKeepsWhatWasThere(t *testing.T) {
	bareMac(t)
	download = func(string, int64) ([]byte, error) { return pluginRepoArchive(t), nil }
	if err := fetchOwnPlugins(); err != nil {
		t.Fatal(err)
	}
	download = func(string, int64) ([]byte, error) { return archive(t, file("repo-main/README.md", "x", 0o644)), nil }
	if err := fetchOwnPlugins(); err == nil {
		t.Fatal("an incomplete plugin must be refused")
	}
	if _, err := os.Stat(filepath.Join(ownDir("plugins"), "claude", "scripts", "run-hook.sh")); err != nil {
		t.Fatal("the working copy must stay", err)
	}
}

func TestOwnPython(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a shell script as the fake Python")
	}
	bareMac(t)
	data := archive(t,
		file("python/bin/python3.12", "#!/bin/sh\necho Python 3.12.16\n", 0o755),
		link("python/bin/python3", "python3.12"))
	download = func(string, int64) ([]byte, error) { return data, nil }
	old := pythonBuilds
	defer func() { pythonBuilds = old }()
	pythonBuilds = map[string]pythonBuild{runtime.GOARCH: {"cpu", strings.Repeat("0", 64)}}
	if err := installOwnPython(); err == nil || !strings.Contains(err.Error(), "not the expected file") {
		t.Fatalf("a changed file must be refused, got %v", err)
	}
	if _, err := os.Stat(ownDir("python")); err == nil {
		t.Fatal("a refused Python must not be put in place")
	}
	sum := sha256.Sum256(data)
	pythonBuilds = map[string]pythonBuild{runtime.GOARCH: {"cpu", hex.EncodeToString(sum[:])}}
	if err := installOwnPython(); err != nil {
		t.Fatal(err)
	}
	if needsOwnPython() || hookRuntimeWarning() != "" {
		t.Fatal("our own Python must count")
	}
	if err := removeOwnDirs(); err != nil || ownPythonWorks() {
		t.Fatal("uninstall must remove it", err)
	}
}

func TestUnpackStaysInItsFolder(t *testing.T) {
	for what, c := range map[string]struct {
		links bool
		e     entry
	}{
		"parent folder":        {true, file("r/../../x", "x", 0o644)},
		"absolute path":        {true, file("r//etc/x", "x", 0o644)},
		"link outside":         {true, link("r/a", "../x")},
		"absolute link":        {true, link("r/a", "/etc")},
		"link where not known": {false, link("r/a", "b")},
		"hard link":            {true, entry{tar.Header{Name: "r/a", Typeflag: tar.TypeLink, Linkname: "r/b"}, ""}},
	} {
		dir := filepath.Join(t.TempDir(), "in")
		os.Mkdir(dir, 0o700)
		if err := unpack(archive(t, c.e), dir, c.links); err == nil {
			t.Errorf("%s: must be refused", what)
		}
		if out, _ := os.ReadDir(filepath.Dir(dir)); len(out) != 1 {
			t.Errorf("%s: wrote outside its folder", what)
		}
	}
}

func TestUninstallForgetsOurCopy(t *testing.T) {
	bareMac(t)
	os.MkdirAll(ownDir("plugins"), 0o700)
	var calls []string
	oldRun := run
	defer func() { run = oldRun }()
	run = func(name string, args ...string) (string, error) {
		c := name + " " + strings.Join(args, " ")
		calls = append(calls, c)
		switch c {
		case "claude plugin list --json":
			return "[]", nil
		case "claude plugin marketplace list":
			return "agentguards\n  Source: Directory (" + ownDir("plugins") + ")", nil
		case "codex plugin marketplace list":
			return "agentguards-codex  /somewhere/else", nil
		}
		return "", nil
	}
	for _, a := range allAgents() {
		if err := a.Uninstall(); err != nil {
			t.Fatal(err)
		}
	}
	got := strings.Join(calls, "\n")
	if !strings.Contains(got, "claude plugin marketplace remove agentguards") {
		t.Fatalf("Claude would keep pointing at a removed folder:\n%s", got)
	}
	if strings.Contains(got, "codex plugin marketplace remove") {
		t.Fatalf("a marketplace that isn't ours must stay:\n%s", got)
	}
}

func TestInstallAgainRefreshesCodexFromOurFolder(t *testing.T) {
	withHome(t)
	for source, wantAdd := range map[string]bool{ownDir("plugins"): true, "/x/.codex/.tmp/marketplaces/agentguards-codex": false} {
		f := &fakeRunner{replies: map[string]string{
			"codex plugin marketplace list":          "agentguards-codex  " + source,
			"codex plugin list -m agentguards-codex": codexPlugin + "  installed, enabled  0.2.33\n",
		}}
		f.install(t)
		if err := codexAgent().Install(); err != nil {
			t.Fatal(err)
		}
		calls := strings.Join(f.calls, "\n")
		if strings.Contains(calls, "codex plugin add "+codexPlugin) != wantAdd || strings.Contains(calls, "plugin remove") {
			t.Fatalf("marketplace %s:\n%s", source, calls)
		}
	}
}
