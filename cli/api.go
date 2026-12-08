package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

var httpClient = &http.Client{Timeout: 20 * time.Second}

// apiBase is the AgentGuards REST base. AGENTGUARDS_URL overrides it (the same
// variable the hooks read), e.g. for testing against a local API.
func apiBase() string {
	if u := strings.TrimRight(os.Getenv("AGENTGUARDS_URL"), "/"); u != "" {
		return u
	}
	return "https://prod.agentguards.co"
}

// postJSON sends body as JSON and decodes the response into out (if non-nil).
// It returns the HTTP status so callers can read RFC 8628 errors from 400s.
func postJSON(path string, body any, apiKey string, out any) (int, error) {
	return postJSONTo(apiBase(), path, body, apiKey, out)
}

// postJSONTo is postJSON against a given server (a company install's config.json URL).
func postJSONTo(base, path string, body any, apiKey string, out any) (int, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return 0, err
	}
	req, err := http.NewRequest(http.MethodPost, base+path, bytes.NewReader(b))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-AgentGuards-Client", "installer/"+version)
	if apiKey != "" {
		req.Header.Set("X-API-Key", apiKey)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return resp.StatusCode, err
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return resp.StatusCode, fmt.Errorf("unexpected response (HTTP %d)", resp.StatusCode)
		}
	}
	return resp.StatusCode, nil
}

// keyClient never follows a redirect, so the key goes only to apiBase().
var keyClient = &http.Client{
	Timeout:       10 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// keyStatus checks a key with a read-only request that records no usage (the
// account's checks settings), so a tool can run it on every refresh without
// spending quota. "works", "rejected" (revoked or unknown) or "unknown".
func keyStatus(apiKey string) string {
	return keyStatusAt(apiBase(), apiKey)
}

// keyStatusAt is keyStatus against a given server.
func keyStatusAt(base, apiKey string) string {
	req, err := http.NewRequest(http.MethodGet, base+"/dashboard/checks", nil)
	if err != nil {
		return "unknown"
	}
	req.Header.Set("X-AgentGuards-Client", "installer/"+version)
	req.Header.Set("X-API-Key", apiKey)
	resp, err := keyClient.Do(req)
	if err != nil {
		return "unknown"
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	switch {
	case resp.StatusCode == 401 || resp.StatusCode == 403:
		return "rejected"
	case resp.StatusCode == 200:
		return "works"
	}
	return "unknown"
}

// errKeyRejected means the API refused the key itself (revoked or unknown) —
// the only checkKey failure that justifies getting a new key. Network errors,
// timeouts, 5xx and quota (429) say nothing about the key and must never trigger
// a new sign-in: each one would mint another key toward the plan's limit.
var errKeyRejected = errors.New("the key was rejected")

// checkKey sends one harmless screening request with the key. It is also the
// tenant's first request, which is what the dashboard counts as "connected".
func checkKey(apiKey string) error {
	var out struct {
		Decision string `json:"decision"`
		Detail   any    `json:"detail"`
	}
	status, err := postJSON("/v1/guardrails/evaluate-input",
		map[string]string{"text": "AgentGuards installer connectivity check"}, apiKey, &out)
	if err != nil {
		return fmt.Errorf("could not reach AgentGuards at %s: %w", apiBase(), err)
	}
	switch {
	case status == 401 || status == 403:
		return fmt.Errorf("%w (HTTP %d)", errKeyRejected, status)
	case status == 429:
		return fmt.Errorf("the key works, but this account is over its request quota (HTTP 429)")
	case status != 200:
		return fmt.Errorf("unexpected response from AgentGuards (HTTP %d)", status)
	}
	return nil
}
