package mcpserver

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/internal/plugin/scope"
	"github.com/Autumn-27/artex/internal/plugin/sendguard"
	"github.com/Autumn-27/artex/traffic"
)

// The three-gate send pipeline (with physical out-of-band human approval):
//
//	gate 1 (rules)   sendguard.Check - hard blockers across URL/headers/body, never overridable
//	gate 2 (agent)   the caller must state purpose, expected result, risk notes and attest minimality
//	gate 3 (human)   out-of-band TTY approval: action=preview writes a pending file and returns an
//	                 approval_id; the HUMAN must run `artex-mcp approve <id>` in an interactive
//	                 terminal and type APPROVE to receive a single-use approval_token. The agent
//	                 cannot self-approve or pipe stdin into `approve`.
const (
	sendMinInterval  = 5 * time.Second
	sendMaxPerRun    = 10
	sendPendingTTL   = 10 * time.Minute
	sendMaxRawOutput = 30000
)

type pendingSend struct {
	req     traffic.ReplayRequest
	verdict sendguard.Verdict
	created time.Time
}

type sendState struct {
	mu      sync.Mutex
	pending map[string]*pendingSend
	last    time.Time
	count   int
}

func sendTools(d Deps) []Tool {
	st := &sendState{pending: map[string]*pendingSend{}}
	return []Tool{{
		Name:        "request_send",
		Title:       "Send one request (out-of-band human CLI approval required)",
		Destructive: true,
		OpenWorld:   true,
		Description: "Send at most ONE HTTP request for minimal manual verification, behind three strict gates: " +
			"(1) hard rules: in-scope target, http(s), non-destructive method, no DB/OS/DoS/post-exploitation payload in URL/headers/body, no SMS/OTP/captcha or high-risk write endpoints; " +
			"(2) agent self-check: state purpose, expected_result, risk_notes and minimal=true; " +
			"(3) out-of-band human approval: action=preview saves the exact request and returns approval_id. " +
			"STOP and show the exact request to the user. The user must personally run `artex-mcp approve <approval_id>` in an interactive terminal (TTY), type APPROVE, and hand you the single-use approval_token. " +
			"NEVER run `artex-mcp approve` yourself or attempt automated/batch sending. Max 10 sends per run, 5s minimum interval.",
		Schema: obj(map[string]any{
			"action":          enum("preview first; call send only with a human-issued approval_token", "preview", "send"),
			"method":          str("HTTP method (GET/HEAD/OPTIONS/POST/PUT/PATCH)"),
			"url":             str("absolute http(s) URL, strictly in scope"),
			"headers":         map[string]any{"type": "array", "description": "request headers", "items": obj(map[string]any{"name": str("header name"), "value": str("header value")})},
			"body":            str("request body, max 64 KiB"),
			"purpose":         str("gate 2: what single minimal hypothesis does this request verify?"),
			"expected_result": str("gate 2: what do you expect to observe, and why does it stop at minimum proof?"),
			"risk_notes":      str("gate 2: blast radius, confirmation of own test account only, no production mutation"),
			"minimal":         boolp("gate 2: true = this is the smallest single request that proves the point"),
			"approval_id":     str("gate 3: the id returned by preview (send only)"),
			"approval_token":  str("gate 3: single-use token issued by the human running `artex-mcp approve <approval_id>` in an interactive terminal (send only)"),
		}, "action"),
		Handler: func(ctx context.Context, raw json.RawMessage) (string, error) {
			var a struct {
				Action         string             `json:"action"`
				Method         string             `json:"method"`
				URL            string             `json:"url"`
				Headers        []sendguard.Header `json:"headers"`
				Body           string             `json:"body"`
				Purpose        string             `json:"purpose"`
				ExpectedResult string             `json:"expected_result"`
				RiskNotes      string             `json:"risk_notes"`
				Minimal        bool               `json:"minimal"`
				ApprovalID     string             `json:"approval_id"`
				ApprovalToken  string             `json:"approval_token"`
			}
			if err := decodeArgs(raw, &a); err != nil {
				return "", err
			}
			p, err := activeProject(d)
			if err != nil {
				return "", err
			}
			rules, err := d.Store.ListScopeRules(p.ID)
			if err != nil {
				return "", err
			}
			matcher := scope.New(rules)

			switch a.Action {
			case "preview":
				if err := selfCheck(a.Purpose, a.ExpectedResult, a.RiskNotes, a.Minimal); err != nil {
					return "", err
				}
				method := strings.ToUpper(strings.TrimSpace(a.Method))
				req := sendguard.Request{Method: method, URL: a.URL, Headers: a.Headers, Body: []byte(a.Body)}
				verdict := sendguard.Check(req, matcher, sendguard.DefaultLimits())
				if !verdict.Allowed {
					return "", fmt.Errorf("gate 1 (rules) refused: %s", strings.Join(verdict.Blockers, "; "))
				}
				id := newApprovalID()
				now := time.Now()
				pendFile := sendguard.PendingApproval{
					ID:             id,
					RequestHash:    sendguard.RequestHash(req),
					Method:         method,
					URL:            a.URL,
					Headers:        a.Headers,
					Body:           a.Body,
					Purpose:        a.Purpose,
					ExpectedResult: a.ExpectedResult,
					RiskNotes:      a.RiskNotes,
					Verdict:        verdict,
					CreatedAt:      now,
					ExpiresAt:      now.Add(sendPendingTTL),
				}
				if err := sendguard.SavePending(d.DataDir, pendFile); err != nil {
					return "", fmt.Errorf("save pending approval: %w", err)
				}
				st.mu.Lock()
				for k, v := range st.pending {
					if time.Since(v.created) > sendPendingTTL {
						delete(st.pending, k)
					}
				}
				st.pending[id] = &pendingSend{
					req: traffic.ReplayRequest{
						Method:  method,
						URL:     a.URL,
						Headers: toReplayHeaders(a.Headers),
						Body:    []byte(a.Body),
					},
					verdict: verdict,
					created: now,
				}
				st.mu.Unlock()
				return jsonText(map[string]any{
					"approval_id": id,
					"preview": map[string]any{
						"method":  method,
						"url":     a.URL,
						"headers": a.Headers,
						"body":    a.Body,
					},
					"risk":            verdict,
					"expires_in":      "10m",
					"approve_command": fmt.Sprintf("artex-mcp approve --data %q %s", d.DataDir, id),
					"next": "STOP. Show the exact request, risk verdict and approve_command to the user. " +
						"Do NOT run `artex-mcp approve` yourself (it requires an interactive human TTY). " +
						"Wait for the user to inspect, type APPROVE in their terminal, and give you the single-use approval_token.",
				})
			case "send":
				id := strings.TrimSpace(a.ApprovalID)
				if id == "" {
					return "", fmt.Errorf("gate 3: approval_id is required; run action=preview first")
				}
				token := strings.TrimSpace(a.ApprovalToken)
				if token == "" {
					return "", fmt.Errorf("gate 3 (human) refused: approval_token is required; ask the user to run `artex-mcp approve %s` in their interactive terminal", id)
				}
				st.mu.Lock()
				pend, ok := st.pending[id]
				delete(st.pending, id) // single use, even if sending fails
				st.mu.Unlock()
				if !ok {
					return "", fmt.Errorf("gate 3: unknown or already used approval_id")
				}
				if time.Since(pend.created) > sendPendingTTL {
					return "", fmt.Errorf("gate 3: approval expired; preview the request again")
				}
				guardReq := sendguard.Request{
					Method: pend.req.Method, URL: pend.req.URL,
					Headers: fromReplayHeaders(pend.req.Headers), Body: pend.req.Body,
				}
				// Gate 3: verify physical out-of-band human CLI approval record + request hash.
				if err := sendguard.ConsumeApproved(d.DataDir, id, token, guardReq); err != nil {
					return "", err
				}
				// Gate 1 again on send: scope or rules may have changed meanwhile.
				verdict := sendguard.Check(guardReq, matcher, sendguard.DefaultLimits())
				if !verdict.Allowed {
					return "", fmt.Errorf("gate 1 (rules) refused on send: %s", strings.Join(verdict.Blockers, "; "))
				}
				proxyAddr := strings.TrimSpace(d.Traffic.ProxyAddr())
				if proxyAddr == "" || proxyAddr == "http://" || proxyAddr == "https://" {
					return "", fmt.Errorf("the recording proxy is not running: sends go through it so the exchange is recorded; start `artex-mcp proxy` or pass --proxy")
				}
				st.mu.Lock()
				if !st.last.IsZero() && time.Since(st.last) < sendMinInterval {
					wait := sendMinInterval - time.Since(st.last)
					st.mu.Unlock()
					return "", fmt.Errorf("rate limit: wait %s before the next send", wait.Round(time.Millisecond))
				}
				if st.count >= sendMaxPerRun {
					st.mu.Unlock()
					return "", fmt.Errorf("rate limit: %d sends reached for this run", sendMaxPerRun)
				}
				st.last = time.Now()
				st.count++
				st.mu.Unlock()

				sendCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
				defer cancel()
				res, err := d.Traffic.Replay(sendCtx, pend.req)
				if err != nil {
					return "", fmt.Errorf("send failed: %w", err)
				}
				raw, cut := truncateUTF8(res.Raw, sendMaxRawOutput)
				return jsonText(map[string]any{
					"status":      res.Status,
					"duration_ms": res.DurationMS,
					"recorded":    res.Recorded,
					"truncated":   res.Truncated || cut,
					"response":    raw,
					"note":        "The proxy recorded this exchange. STOP if this proves the finding: locate it with traffic_search, bind it as evidence, and never perform post-exploitation.",
				})
			default:
				return "", fmt.Errorf("unknown action %q (preview|send)", a.Action)
			}
		},
	}}
}

// selfCheck is gate 2: the caller must justify the request and attest it is
// minimal before a preview is even built.
func selfCheck(purpose, expected, riskNotes string, minimal bool) error {
	if len(strings.TrimSpace(purpose)) < 10 {
		return fmt.Errorf("gate 2 (self-check): purpose is required - what exactly does this request verify?")
	}
	if strings.TrimSpace(expected) == "" {
		return fmt.Errorf("gate 2 (self-check): expected_result is required - what do you expect to observe?")
	}
	if strings.TrimSpace(riskNotes) == "" {
		return fmt.Errorf("gate 2 (self-check): risk_notes is required - blast radius and why it is acceptable")
	}
	if !minimal {
		return fmt.Errorf("gate 2 (self-check): minimal must be true - send the smallest request that proves the point")
	}
	return nil
}

func newApprovalID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%016x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

func toReplayHeaders(hs []sendguard.Header) []traffic.ReplayHeader {
	out := make([]traffic.ReplayHeader, 0, len(hs))
	for _, h := range hs {
		out = append(out, traffic.ReplayHeader{Name: h.Name, Value: h.Value})
	}
	return out
}

func fromReplayHeaders(hs []traffic.ReplayHeader) []sendguard.Header {
	out := make([]sendguard.Header, 0, len(hs))
	for _, h := range hs {
		out = append(out, sendguard.Header{Name: h.Name, Value: h.Value})
	}
	return out
}
