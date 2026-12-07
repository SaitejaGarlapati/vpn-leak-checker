package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/SaitejaGarlapati/vpn-leak-checker/internal/verdict"
)

var sample = []verdict.Result{
	{ID: "ipv4-route", Title: "IPv4 route", Status: verdict.Pass, Summary: "IPv4 traffic leaves via wg0.", Details: []string{"it is a point-to-point link"}},
	{ID: "dns-leak", Title: "DNS leak test", Remote: true, Status: verdict.Fail, Summary: "DNS queries reach your ISP's resolvers."},
}

func TestText(t *testing.T) {
	ov := verdict.Summarize(sample, false)
	var buf bytes.Buffer
	if err := Text(&buf, sample, ov, Meta{Version: "v1.2.3", Contacted: []string{"a.example", "b.example"}}, false); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{
		"vpnleak v1.2.3",
		"Local checks (no traffic sent)",
		"  PASS   IPv4 route     IPv4 traffic leaves via wg0.",
		"                        - it is a point-to-point link",
		"Remote checks (contacted a.example, b.example)",
		"  FAIL   DNS leak test  DNS queries reach your ISP's resolvers.",
		"LEAK DETECTED: 1 check failed.",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "\x1b[") {
		t.Error("color escapes in uncolored output")
	}
}

func TestTextColorAndOffline(t *testing.T) {
	var buf bytes.Buffer
	if err := Text(&buf, sample, verdict.Summarize(sample, false), Meta{Offline: true}, true); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "\x1b[1;31mFAIL ") {
		t.Errorf("FAIL isn't red:\n%q", buf.String())
	}
	if !strings.Contains(buf.String(), "(skipped: --offline)") {
		t.Error("offline note missing")
	}
}

func TestJSON(t *testing.T) {
	var buf bytes.Buffer
	if err := JSON(&buf, sample, verdict.Summarize(sample, false), Meta{Version: "v1.2.3"}); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Tool      string   `json:"tool"`
		Verdict   string   `json:"verdict"`
		ExitCode  int      `json:"exit_code"`
		Contacted []string `json:"contacted"`
		Results   []struct {
			ID     string `json:"id"`
			Status string `json:"status"`
		} `json:"results"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, buf.String())
	}
	if doc.Tool != "vpnleak" || doc.Verdict != "leak" || doc.ExitCode != 1 || doc.Contacted == nil {
		t.Errorf("doc = %+v", doc)
	}
	if len(doc.Results) != 2 || doc.Results[1].Status != "fail" {
		t.Errorf("results = %+v", doc.Results)
	}
}

func TestTextStripsControlCharacters(t *testing.T) {
	rs := []verdict.Result{{ID: "x", Title: "X", Status: verdict.Pass, Summary: "ok\x1b[2K", Details: []string{"a\rb"}}}
	var buf bytes.Buffer
	if err := Text(&buf, rs, verdict.Summarize(rs, false), Meta{}, false); err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(buf.String(), "\x1b\r") {
		t.Errorf("control characters reached the terminal: %q", buf.String())
	}
}
