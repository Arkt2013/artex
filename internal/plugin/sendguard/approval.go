package sendguard

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var validApprovalID = regexp.MustCompile(`^[a-f0-9]{8,64}$`)

// PendingApproval is written by action=preview so a human can inspect the exact
// request out-of-band in their own terminal via `artex-mcp approve <id>`.
type PendingApproval struct {
	ID             string    `json:"id"`
	RequestHash    string    `json:"request_hash"`
	Method         string    `json:"method"`
	URL            string    `json:"url"`
	Headers        []Header  `json:"headers,omitempty"`
	Body           string    `json:"body,omitempty"`
	Purpose        string    `json:"purpose"`
	ExpectedResult string    `json:"expected_result"`
	RiskNotes      string    `json:"risk_notes"`
	Verdict        Verdict   `json:"verdict"`
	CreatedAt      time.Time `json:"created_at"`
	ExpiresAt      time.Time `json:"expires_at"`
}

// ApprovedRecord is created ONLY after interactive human confirmation in the CLI.
type ApprovedRecord struct {
	ID          string    `json:"id"`
	RequestHash string    `json:"request_hash"`
	Token       string    `json:"token"`
	ApprovedAt  time.Time `json:"approved_at"`
	ExpiresAt   time.Time `json:"expires_at"`
}

// RequestHash binds an approval cryptographically to the exact request bytes.
func RequestHash(req Request) string {
	h := sha256.New()
	h.Write([]byte(strings.ToUpper(strings.TrimSpace(req.Method))))
	h.Write([]byte("\n"))
	h.Write([]byte(strings.TrimSpace(req.URL)))
	h.Write([]byte("\n"))
	for _, hdr := range req.Headers {
		h.Write([]byte(hdr.Name))
		h.Write([]byte(":"))
		h.Write([]byte(hdr.Value))
		h.Write([]byte("\n"))
	}
	h.Write([]byte("\n"))
	h.Write(req.Body)
	return hex.EncodeToString(h.Sum(nil))
}

func approvalsDir(dataDir string) string {
	return filepath.Join(dataDir, "approvals")
}

func pendingPath(dataDir, id string) (string, error) {
	if !validApprovalID.MatchString(id) {
		return "", errors.New("invalid approval_id format")
	}
	return filepath.Join(approvalsDir(dataDir), id+".pending.json"), nil
}

func approvedPath(dataDir, id string) (string, error) {
	if !validApprovalID.MatchString(id) {
		return "", errors.New("invalid approval_id format")
	}
	return filepath.Join(approvalsDir(dataDir), id+".approved.json"), nil
}

// SavePending persists a previewed request for out-of-band human inspection.
func SavePending(dataDir string, p PendingApproval) error {
	pp, err := pendingPath(dataDir, p.ID)
	if err != nil {
		return err
	}
	dir := approvalsDir(dataDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create approvals dir: %w", err)
	}
	PruneExpiredApprovals(dataDir, time.Now())
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(pp, b, 0o600)
}

// PruneExpiredApprovals cleans up expired approval files.
func PruneExpiredApprovals(dataDir string, now time.Time) {
	entries, err := os.ReadDir(approvalsDir(dataDir))
	if err != nil {
		return
	}
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		full := filepath.Join(approvalsDir(dataDir), ent.Name())
		info, err := ent.Info()
		if err != nil {
			continue
		}
		if now.Sub(info.ModTime()) > time.Hour {
			_ = os.Remove(full)
		}
	}
}

// ApproveInteractive displays the exact request to a human on out and requires
// typing "APPROVE" on in. When requireTTY is true, stdin must be a real
// interactive terminal device so an automated agent cannot pipe "APPROVE"
// through bash to self-approve.
func ApproveInteractive(dataDir, id string, in *os.File, out io.Writer, requireTTY bool) (ApprovedRecord, error) {
	if requireTTY {
		if in == nil {
			return ApprovedRecord{}, errors.New("refused: interactive terminal (TTY) is required for human approval")
		}
		fi, err := in.Stat()
		if err != nil || (fi.Mode()&os.ModeCharDevice) == 0 {
			return ApprovedRecord{}, errors.New("refused: stdin is not an interactive terminal (TTY); automated or piped approval is strictly forbidden")
		}
	}
	pp, err := pendingPath(dataDir, id)
	if err != nil {
		return ApprovedRecord{}, err
	}
	ap, err := approvedPath(dataDir, id)
	if err != nil {
		return ApprovedRecord{}, err
	}
	raw, err := os.ReadFile(pp)
	if err != nil {
		return ApprovedRecord{}, fmt.Errorf("pending approval %q not found (expired or already used)", id)
	}
	var pend PendingApproval
	if err := json.Unmarshal(raw, &pend); err != nil {
		return ApprovedRecord{}, fmt.Errorf("corrupt pending approval: %w", err)
	}
	now := time.Now()
	if now.After(pend.ExpiresAt) {
		_ = os.Remove(pp)
		return ApprovedRecord{}, errors.New("approval expired; preview the request again")
	}

	fmt.Fprintf(out, "=== ARTEX OUT-OF-BAND HUMAN APPROVAL ===\n")
	fmt.Fprintf(out, "Approval ID : %s\n", pend.ID)
	fmt.Fprintf(out, "Risk Tier   : %s\n", pend.Verdict.Risk)
	fmt.Fprintf(out, "Purpose     : %s\n", pend.Purpose)
	fmt.Fprintf(out, "Expected    : %s\n", pend.ExpectedResult)
	fmt.Fprintf(out, "Risk Notes  : %s\n", pend.RiskNotes)
	for _, w := range pend.Verdict.Warnings {
		fmt.Fprintf(out, "WARNING     : %s\n", w)
	}
	fmt.Fprintf(out, "\n--- EXACT REQUEST ---\n%s %s\n", pend.Method, pend.URL)
	for _, h := range pend.Headers {
		fmt.Fprintf(out, "%s: %s\n", h.Name, h.Value)
	}
	if pend.Body != "" {
		fmt.Fprintf(out, "\n%s\n", pend.Body)
	}
	fmt.Fprintf(out, "\n--- LEGAL & SRC COMPLIANCE CHECK ---\n")
	fmt.Fprintf(out, "Confirm this target is explicitly authorized, uses ONLY your own test account,\n")
	fmt.Fprintf(out, "will NOT alter production data, and stops at minimum proof.\n")
	fmt.Fprintf(out, "Type exact word APPROVE to issue a single-use token (anything else cancels): ")

	scanner := bufio.NewScanner(in)
	if !scanner.Scan() || strings.TrimSpace(scanner.Text()) != "APPROVE" {
		_ = os.Remove(pp)
		return ApprovedRecord{}, errors.New("cancelled by human operator; pending request deleted")
	}

	tok, err := randomHex(16)
	if err != nil {
		return ApprovedRecord{}, err
	}
	rec := ApprovedRecord{
		ID:          pend.ID,
		RequestHash: pend.RequestHash,
		Token:       tok,
		ApprovedAt:  now,
		ExpiresAt:   pend.ExpiresAt,
	}
	b, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return ApprovedRecord{}, err
	}
	if err := os.WriteFile(ap, b, 0o600); err != nil {
		return ApprovedRecord{}, err
	}
	return rec, nil
}

// ConsumeApproved validates and atomically consumes a human-signed approval
// record. Both pending and approved files are removed on any call to enforce
// strict single-use semantics.
func ConsumeApproved(dataDir, id, token string, req Request) error {
	pp, err := pendingPath(dataDir, id)
	if err != nil {
		return fmt.Errorf("gate 3 (human): %w", err)
	}
	ap, err := approvedPath(dataDir, id)
	if err != nil {
		return fmt.Errorf("gate 3 (human): %w", err)
	}
	raw, err := os.ReadFile(ap)
	if err != nil {
		return fmt.Errorf("gate 3 (human) refused: request %q has NOT been approved by a human in an interactive terminal; run `artex-mcp approve %s` yourself first", id, id)
	}
	// Consume immediately (single-use even if validation fails).
	_ = os.Remove(ap)
	_ = os.Remove(pp)

	var rec ApprovedRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return errors.New("gate 3 (human): corrupt approval record")
	}
	if time.Now().After(rec.ExpiresAt) {
		return errors.New("gate 3 (human): approval expired; preview and approve again")
	}
	token = strings.TrimSpace(token)
	if token == "" || subtle.ConstantTimeCompare([]byte(token), []byte(rec.Token)) != 1 {
		return errors.New("gate 3 (human) refused: invalid approval_token")
	}
	wantHash := RequestHash(req)
	if subtle.ConstantTimeCompare([]byte(wantHash), []byte(rec.RequestHash)) != 1 {
		return errors.New("gate 3 (human) refused: request payload differs from what the human approved")
	}
	return nil
}

func randomHex(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
