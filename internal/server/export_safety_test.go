package server

import (
	"bytes"
	"encoding/csv"
	"regexp"
	"strings"
	"testing"

	"pqc-monitor/internal/model"
)

func TestCSVSafe(t *testing.T) {
	cases := map[string]string{
		`=HYPERLINK("http://evil.example","x")`: `'=HYPERLINK("http://evil.example","x")`,
		"+1":                                    "'+1",
		"-2":                                    "'-2",
		"@SUM(A1)":                              "'@SUM(A1)",
		"\tcmd":                                 "'\tcmd",
		"\rcmd":                                 "'\rcmd",
		"Google Chrome":                         "Google Chrome",
		"cloudflare.com:443":                    "cloudflare.com:443",
		"X25519MLKEM768":                        "X25519MLKEM768",
		"":                                      "",
	}
	for in, want := range cases {
		if got := csvSafe(in); got != want {
			t.Errorf("csvSafe(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestExportCSVNeutralizesFormulaHost(t *testing.T) {
	snap := model.Snapshot{Connections: []model.Connection{{
		PID: 7, AppName: "@evil", RemoteIP: "203.0.113.9", RemotePort: 443,
		Hostname: `=HYPERLINK("evil.example","x")`,
	}}}
	raw, err := ExportCSV(snap)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(bytes.NewReader(raw)).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if got := rows[1][0]; got != "'@evil" {
		t.Errorf("app cell = %q, want '@evil", got)
	}
	if got := rows[1][2]; !strings.HasPrefix(got, `'=HYPERLINK(`) {
		t.Errorf("destino cell = %q, want apostrophe-prefixed formula", got)
	}
}

func TestEscapeMDNeutralizesLinksAndHTML(t *testing.T) {
	got := escapeMD("[click](http://evil.example) <img src=x> `code` ![i](x) a|b\nc")
	if strings.Contains(got, "\n") {
		t.Errorf("escapeMD kept a newline: %q", got)
	}
	// Every Markdown metacharacter must be preceded by a backslash.
	unescaped := regexp.MustCompile("(^|[^\\\\])[\\[\\]()<>`!|]")
	if m := unescaped.FindString(got); m != "" {
		t.Errorf("escapeMD left %q unescaped in %q", m, got)
	}
	if !strings.Contains(got, `\[click\]\(http://evil.example\)`) {
		t.Errorf("escapeMD = %q, want escaped link syntax kept literal", got)
	}

	md := string(ExportMarkdown(model.Snapshot{Apps: []model.AppSummary{{AppName: "[click](http://evil.example)"}}}))
	if strings.Contains(md, "[click](http://evil.example)") {
		t.Errorf("Markdown report renders an injected link:\n%s", md)
	}

	// Control/bidi characters from remote data must not survive raw in Markdown.
	got = escapeMD("ssh\x1b[2J\x07\u202een")
	if strings.ContainsAny(got, "\x1b\x07\u202e") {
		t.Errorf("escapeMD kept raw control/bidi characters: %q", got)
	}
	if !strings.Contains(got, `\u001b`) || !strings.Contains(got, `\u202e`) {
		t.Errorf("escapeMD = %q, want escaped control and bidi characters", got)
	}
}
