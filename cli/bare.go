package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// A Mac without Apple's developer tools has no Git and no Python: /usr/bin/git and
// /usr/bin/python3 are placeholders that only open a window offering the tools. Agents
// fetch plugins with Git and our hooks are Python, so on such a computer the installer
// brings both itself, in its own folder (configDir):
//
//	plugins/  the plugin repo, downloaded as an archive and added as a local marketplace
//	python/   a private Python (python-build-standalone), used only by our hooks
//	          (claude/scripts/run-hook.sh and codex/scripts/run-hook.sh look there)

// Swapped in tests, and pluginArchive with -ldflags to try an unreleased plugin.
var (
	isMac         = runtime.GOOS == "darwin"
	pluginArchive = "https://codeload.github.com/" + pluginRepo + "/tar.gz/refs/heads/main"
	pythonArchive = "https://github.com/astral-sh/python-build-standalone/releases/download/20261215/" +
		"cpython-3.12.16+20261215-%s-apple-darwin-install_only_stripped.tar.gz"
	// The checksums GitHub lists for that release. A new version needs new ones.
	pythonBuilds = map[string]pythonBuild{
		"arm64": {"aarch64", "608715a9847420a9928bdf8d2fb8138b85fdd688880a5f957c25513160597255"},
		"amd64": {"x86_64", "c6383b7e07bfda82bde259e716b1a66b57e794601bc883c4a60a14d5685fa995"},
	}
	appleToolsInstalled = func() bool { return exec.Command("/usr/bin/xcode-select", "-p").Run() == nil }
)

type pythonBuild struct{ cpu, sha256 string }

// isPlaceholder: starting this program would only open Apple's window.
func isPlaceholder(path string) bool {
	return isMac && filepath.Dir(path) == "/usr/bin" && !appleToolsInstalled()
}

func gitWorks() bool {
	p, err := lookPath("git")
	return err == nil && !isPlaceholder(p)
}

func ownDir(name string) string {
	dir, err := configDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, name)
}

func ownPython() string { return filepath.Join(ownDir("python"), "bin", "python3") }

func ownPythonWorks() bool {
	if _, err := os.Stat(ownPython()); err != nil {
		return false
	}
	return pythonRuns(ownPython())
}

func needsOwnPython() bool {
	_, built := pythonBuilds[runtime.GOARCH]
	return isMac && built && !pythonWorks("python3") && !ownPythonWorks()
}

// needsOwnPlugins stays true once they are there, Git or not: the agent's marketplace
// points at that folder, so it is the one to refresh.
func needsOwnPlugins() bool {
	if os.Getenv("AGENTGUARDS_PLUGIN_SOURCE") != "" {
		return false
	}
	st, err := os.Stat(ownDir("plugins"))
	return (err == nil && st.IsDir()) || !gitWorks()
}

// installOwnPython puts the private Python in place and checks that it starts and has
// HTTPS, which the hooks need.
func installOwnPython() error {
	b := pythonBuilds[runtime.GOARCH]
	data, err := download(fmt.Sprintf(pythonArchive, b.cpu), 100<<20)
	if err != nil {
		return err
	}
	if sum := sha256.Sum256(data); hex.EncodeToString(sum[:]) != b.sha256 {
		return errors.New("the downloaded Python is not the expected file, so it was not used")
	}
	return replaceDir("python", func(tmp string) error {
		if err := unpack(data, tmp, true); err != nil {
			return err
		}
		py := filepath.Join(tmp, "bin", "python3")
		if !pythonRuns(py) || exec.Command(py, "-c", "import json, ssl, urllib.request").Run() != nil {
			return errors.New("the downloaded Python does not work on this computer")
		}
		return nil
	})
}

// fetchOwnPlugins downloads the plugin repo without Git. Codex's marketplace file points
// at GitHub, which needs Git again, so in this copy it points at the folder next to it.
func fetchOwnPlugins() error {
	data, err := download(pluginArchive, 100<<20)
	if err != nil {
		return err
	}
	return replaceDir("plugins", func(tmp string) error {
		if err := unpack(data, tmp, false); err != nil {
			return err
		}
		for _, f := range []string{".claude-plugin/marketplace.json", "claude/scripts/run-hook.sh", "codex/scripts/run-hook.sh"} {
			if _, err := os.Stat(filepath.Join(tmp, filepath.FromSlash(f))); err != nil {
				return fmt.Errorf("the downloaded plugin is incomplete: %s is missing", f)
			}
		}
		return useLocalCodexPlugin(filepath.Join(tmp, ".agents", "plugins", "marketplace.json"))
	})
}

func useLocalCodexPlugin(file string) error {
	b, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return err
	}
	plugins, _ := m["plugins"].([]any)
	if len(plugins) != 1 {
		return errors.New("the downloaded Codex plugin list is not the expected one")
	}
	p, ok := plugins[0].(map[string]any)
	if !ok {
		return errors.New("the downloaded Codex plugin list is not the expected one")
	}
	p["source"] = map[string]string{"source": "local", "path": "./codex"}
	if b, err = json.MarshalIndent(m, "", "  "); err != nil {
		return err
	}
	return os.WriteFile(file, b, 0o600)
}

// replaceDir fills a new folder and only then swaps it with the one in configDir, so a
// failed download leaves what was there.
func replaceDir(name string, fill func(tmp string) error) error {
	dir, err := configDir()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(dir, name+"-new-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	if err := fill(tmp); err != nil {
		return err
	}
	dst, old := filepath.Join(dir, name), tmp+"-old"
	if err := os.Rename(dst, old); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Rename(old, dst)
		return err
	}
	return os.RemoveAll(old)
}

// forgetOwnPlugins removes the marketplace that points at our folder, which is about to go.
func forgetOwnPlugins(agent, marketplace string) error {
	if _, err := os.Stat(ownDir("plugins")); err != nil {
		return nil
	}
	out, err := run(agent, "plugin", "marketplace", "list")
	if err != nil || !strings.Contains(out, ownDir("plugins")) {
		return err
	}
	_, err = run(agent, "plugin", "marketplace", "remove", marketplace)
	return err
}

func removeOwnDirs() error {
	if ownDir("python") == "" {
		return nil
	}
	return errors.Join(os.RemoveAll(ownDir("python")), os.RemoveAll(ownDir("plugins")))
}

var download = func(url string, limit int64) ([]byte, error) {
	resp, err := (&http.Client{Timeout: 10 * time.Minute}).Get(url)
	if err != nil {
		return nil, fmt.Errorf("could not download: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("could not download %s (HTTP %d)", url, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("could not download: %w", err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s is larger than expected", url)
	}
	return data, nil
}

// unpack writes a .tar.gz into dir without its outermost folder. Nothing may land outside
// dir. Links are only for an archive whose checksum we know: a chain of them can point out.
func unpack(data []byte, dir string, links bool) error {
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return err
	}
	left := int64(500 << 20)
	for tr := tar.NewReader(gz); ; {
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if h.Typeflag == tar.TypeXGlobalHeader {
			continue
		}
		_, name, _ := strings.Cut(strings.TrimPrefix(h.Name, "./"), "/")
		if name == "" {
			continue // the outermost folder itself
		}
		if name = filepath.FromSlash(name); !filepath.IsLocal(name) {
			return fmt.Errorf("unsafe path in the download: %q", h.Name)
		}
		dst := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return err
		}
		switch h.Typeflag {
		case tar.TypeDir:
			err = os.MkdirAll(dst, 0o700)
		case tar.TypeReg:
			if left -= h.Size; left < 0 {
				return errors.New("the download is larger than expected")
			}
			err = writeNew(dst, tr, 0o600|os.FileMode(h.Mode)&0o100)
		case tar.TypeSymlink:
			target := filepath.FromSlash(h.Linkname)
			// Windows doesn't call "/x" absolute: it has no drive.
			if !links || strings.HasPrefix(h.Linkname, "/") || filepath.IsAbs(target) || !filepath.IsLocal(filepath.Join(filepath.Dir(name), target)) {
				return fmt.Errorf("unexpected link in the download: %q", h.Name)
			}
			err = os.Symlink(target, dst)
		default:
			return fmt.Errorf("unexpected entry in the download: %q", h.Name)
		}
		if err != nil {
			return err
		}
	}
}

func writeNew(dst string, r io.Reader, mode os.FileMode) error {
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	_, err = io.Copy(f, r)
	return errors.Join(err, f.Close())
}
