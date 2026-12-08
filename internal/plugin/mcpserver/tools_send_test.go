package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/internal/plugin/sendguard"
	"github.com/Autumn-27/artex/internal/plugin/store"
	"github.com/Autumn-27/artex/traffic"
)

func sendTestDeps(t *testing.T, allowReplay bool) Deps {
	t.Helper()
	dir := t.TempDir()
	tr, err := traffic.Open(filepath.Join(dir, "traffic"), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	st, err := store.Open(filepath.Join(dir, "plugin.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	p, err := st.CreateProject("P", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetActiveProject(p.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddScopeRule(p.ID, "allow_domain", "localhost", ""); err != nil {
		t.Fatal(err)
	}
	return Deps{DataDir: dir, Traffic: tr, Store: st, AllowReplay: allowReplay}
}

func findTool(tools []Tool, name string) (Tool, bool) {
	for _, tl := range tools {
		if tl.Name == name {
			return tl, true
		}
	}
	return Tool{}, false
}

func callSend(t *testing.T, tool Tool, args map[string]any) (string, error) {
	t.Helper()
	raw, _ := json.Marshal(args)
	return tool.Handler(context.Background(), raw)
}

func approveInTest(t *testing.T, dataDir, id string) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.WriteString("APPROVE\n")
	w.Close()
	defer r.Close()
	rec, err := sendguard.ApproveInteractive(dataDir, id, r, &bytes.Buffer{}, false)
	if err != nil {
		t.Fatalf("ApproveInteractive: %v", err)
	}
	return rec.Token
}

func TestRequestSendHiddenByDefault(t *testing.T) {
	if _, ok := findTool(BuildTools(sendTestDeps(t, false)), "request_send"); ok {
		t.Fatal("request_send must not be registered without --enable-replay")
	}
}

func TestRequestSendThreeGates(t *testing.T) {
	deps := sendTestDeps(t, true)
	tool, ok := findTool(BuildTools(deps), "request_send")
	if !ok {
		t.Fatal("request_send missing with AllowReplay")
	}
	if !tool.Destructive || !tool.OpenWorld || tool.ReadOnly {
		t.Fatalf("request_send must be marked Destructive=true OpenWorld=true ReadOnly=false")
	}
	base := map[string]any{"method": "GET", "url": "http://localhost:3000/rest/products"}

	// gate 2: no justification
	if _, err := callSend(t, tool, map[string]any{"action": "preview"}); err == nil || !strings.Contains(err.Error(), "gate 2") {
		t.Fatalf("missing purpose must fail gate 2, got %v", err)
	}

	justified := map[string]any{
		"purpose": "check whether the product search reflects input", "expected_result": "200 with results",
		"risk_notes": "read-only GET, no state change", "minimal": true,
	}

	// gate 1: out of scope
	bad := map[string]any{"action": "preview", "url": "https://evil.test/"}
	for k, v := range justified {
		bad[k] = v
	}
	if _, err := callSend(t, tool, bad); err == nil || !strings.Contains(err.Error(), "gate 1") {
		t.Fatalf("out-of-scope must fail gate 1, got %v", err)
	}

	// gate 1: destructive method
	del := map[string]any{"action": "preview", "method": "DELETE", "url": "http://localhost:3000/api/Users/1"}
	for k, v := range justified {
		del[k] = v
	}
	if _, err := callSend(t, tool, del); err == nil || !strings.Contains(err.Error(), "gate 1") {
		t.Fatalf("DELETE must fail gate 1, got %v", err)
	}

	// preview passes and writes a pending approval file on disk
	prev := map[string]any{"action": "preview"}
	for k, v := range base {
		prev[k] = v
	}
	for k, v := range justified {
		prev[k] = v
	}
	text, err := callSend(t, tool, prev)
	if err != nil {
		t.Fatalf("preview: %v", err)
	}
	var pv struct {
		ApprovalID     string `json:"approval_id"`
		ApproveCommand string `json:"approve_command"`
		Risk           struct {
			Allowed bool   `json:"allowed"`
			Risk    string `json:"risk"`
		} `json:"risk"`
	}
	if err := json.Unmarshal([]byte(text), &pv); err != nil {
		t.Fatal(err)
	}
	if pv.ApprovalID == "" || !pv.Risk.Allowed || pv.Risk.Risk != "low" || !strings.Contains(pv.ApproveCommand, "artex-mcp approve") {
		t.Fatalf("unexpected preview: %s", text)
	}

	// gate 3: send without approval_token fails
	if _, err := callSend(t, tool, map[string]any{"action": "send", "approval_id": pv.ApprovalID}); err == nil || !strings.Contains(err.Error(), "gate 3") {
		t.Fatalf("send without approval_token must fail gate 3, got %v", err)
	}

	// gate 3: LLM trying to forge a fake token before human CLI approval must fail
	if _, err := callSend(t, tool, map[string]any{"action": "send", "approval_id": pv.ApprovalID, "approval_token": "forged"}); err == nil || !strings.Contains(err.Error(), "NOT been approved") {
		t.Fatalf("forged token before human approval must fail, got %v", err)
	}

	// Preview again (the forged attempt consumed the in-memory single-use id)
	text2, err := callSend(t, tool, prev)
	if err != nil {
		t.Fatalf("preview 2: %v", err)
	}
	if err := json.Unmarshal([]byte(text2), &pv); err != nil {
		t.Fatal(err)
	}
	// Human approves out-of-band in CLI
	tok := approveInTest(t, deps.DataDir, pv.ApprovalID)

	// With genuine human token, gate 3 passes; proxy is not running in this test so it fails cleanly at proxy check
	_, err = callSend(t, tool, map[string]any{"action": "send", "approval_id": pv.ApprovalID, "approval_token": tok})
	if err == nil || !strings.Contains(err.Error(), "recording proxy is not running") {
		t.Fatalf("send without proxy must explain, got %v", err)
	}

	// Single use: the id & approval record are consumed even by the failed send
	if _, err := callSend(t, tool, map[string]any{"action": "send", "approval_id": pv.ApprovalID, "approval_token": tok}); err == nil || !strings.Contains(err.Error(), "unknown or already used") {
		t.Fatalf("approval id must be single-use, got %v", err)
	}
}
