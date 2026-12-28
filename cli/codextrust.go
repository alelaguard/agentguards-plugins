package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"time"
)

// Codex runs a plugin's hooks only after the user has trusted them, and that stays the
// user's own decision: the installer never sets it. A terminal asks on the first start. The
// ChatGPT app does not (Mac, 2026-12-27): Codex just answers, with AgentGuards installed,
// switched on and never run. So install and doctor ask Codex and say so.

const (
	codexPlugin = "agentguards-codex@agentguards-codex"

	trustInApp      = "In the ChatGPT app, open Settings → Hooks → AgentGuards and choose “Trust all”."
	trustInTerminal = "In a terminal, start Codex, type /hooks and trust the AgentGuards hooks."
)

type codexHook struct {
	PluginID string `json:"pluginId"`
	Enabled  bool   `json:"enabled"`
	// "trusted", "managed" (by the company), "untrusted", or "modified": trusted once, but
	// how the hook is started has changed since.
	Trust string `json:"trustStatus"`
}

var codexHooks = askCodexHooks

var codexAnswerTime = 20 * time.Second

// codexHooksOff: how many of our hooks Codex doesn't run, of how many. An error means it
// couldn't be found out (an older Codex can't say), not that something is wrong.
func codexHooksOff() (off, all int, err error) {
	hooks, err := codexHooks()
	if err != nil {
		return 0, 0, err
	}
	for _, h := range hooks {
		if h.PluginID != codexPlugin {
			continue
		}
		all++
		if !h.Enabled || h.Trust != "trusted" && h.Trust != "managed" {
			off++
		}
	}
	if all == 0 {
		return 0, 0, errors.New("Codex lists no AgentGuards hooks")
	}
	return off, all, nil
}

// askCodexHooks asks Codex's own app server, which needs no sign-in and no network.
func askCodexHooks() ([]codexHook, error) {
	bin, err := agentPath("codex")
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), codexAnswerTime)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "app-server")
	cmd.Dir, _ = os.UserHomeDir() // not a project with hooks of its own
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	type answer struct {
		hooks []codexHook
		err   error
	}
	got := make(chan answer, 1)
	go func() {
		hooks, err := readCodexHooks(out)
		got <- answer{hooks, err}
	}()
	fmt.Fprintf(in, `{"id":1,"method":"initialize","params":{"clientInfo":{"name":"agentguards-installer","version":%q}}}`+"\n"+
		`{"method":"initialized"}`+"\n"+`{"id":2,"method":"hooks/list","params":{}}`+"\n", version)
	var a answer
	select {
	case a = <-got:
	case <-ctx.Done():
		a.err = errors.New("Codex didn't answer in time")
	}
	in.Close() // Codex ends by itself then
	stop := time.AfterFunc(3*time.Second, cancel)
	cmd.Wait()
	stop.Stop()
	return a.hooks, a.err
}

// readCodexHooks reads messages until the answer to request 2.
func readCodexHooks(r io.Reader) ([]codexHook, error) {
	for dec := json.NewDecoder(r); ; {
		var m struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Error  *struct {
				Message string `json:"message"`
			} `json:"error"`
			Result struct {
				Data []struct {
					Hooks []codexHook `json:"hooks"`
				} `json:"data"`
			} `json:"result"`
		}
		if err := dec.Decode(&m); err != nil {
			return nil, fmt.Errorf("Codex gave no list of its hooks: %w", err)
		}
		if m.Method != "" || string(m.ID) != "2" {
			continue
		}
		if m.Error != nil {
			return nil, fmt.Errorf("Codex can't list its hooks: %s", firstLine(m.Error.Message))
		}
		var hooks []codexHook
		for _, d := range m.Result.Data {
			hooks = append(hooks, d.Hooks...)
		}
		return hooks, nil
	}
}
