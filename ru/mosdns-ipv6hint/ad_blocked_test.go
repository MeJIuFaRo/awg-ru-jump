package ad_blocked

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/IrineSistiana/mosdns/v5/pkg/query_context"
	"github.com/miekg/dns"
)

func TestMatcher(t *testing.T) {
	dir := t.TempDir()
	writeFilter(t, dir, "adguard.txt", `! DNS rules
||ads.example^
@@||allowed.ads.example^
||important.ads.example^$important
@@||important.ads.example^
@@||allowed.important.ads.example^$important
||disabled.example^
||disabled.example^$badfilter
||sub.disabled.example^
||sub.disabled.example^$badfilter
/tracker[0-9]+\.example/
||type.example^$dnstype=HTTPS
||rewrite.example^$dnsrewrite=NOERROR;A;192.0.2.1
@@||allowed-exact.example^
example.com##.ads
`)
	writeFilter(t, dir, "stevenblack.txt", `# hosts rules
0.0.0.0 exact.example alias.example # comment
0.0.0.0 allowed-exact.example
:: exact-v6.example
`)
	m, err := newMatcher(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := m.Close(); err != nil {
			t.Error(err)
		}
	})
	for _, tc := range []struct {
		name    string
		qtype   uint16
		blocked bool
	}{
		{"ADS.Example.", dns.TypeA, true},
		{"sub.ads.example.", dns.TypeHTTPS, true},
		{"badads.example.", dns.TypeA, false},
		{"allowed.ads.example.", dns.TypeA, false},
		{"important.ads.example.", dns.TypeA, true},
		{"allowed.important.ads.example.", dns.TypeA, false},
		{"disabled.example.", dns.TypeA, false},
		{"sub.disabled.example.", dns.TypeA, false},
		{"tracker42.example.", dns.TypeA, true},
		{"tracker.example.", dns.TypeA, false},
		{"type.example.", dns.TypeHTTPS, true},
		{"type.example.", dns.TypeA, false},
		{"rewrite.example.", dns.TypeA, false},
		{"example.com.", dns.TypeA, false},
		{"exact.example.", dns.TypeA, true},
		{"alias.example.", dns.TypeA, true},
		{"sub.exact.example.", dns.TypeA, false},
		{"allowed-exact.example.", dns.TypeA, false},
		{"exact-v6.example.", dns.TypeA, true},
	} {
		t.Run(tc.name+dns.TypeToString[tc.qtype], func(t *testing.T) {
			t.Parallel()
			query := new(dns.Msg).SetQuestion(tc.name, tc.qtype)
			blocked, err := m.Match(t.Context(), query_context.NewContext(query))
			if err != nil || blocked != tc.blocked {
				t.Fatalf("Match = %v, %v, want %v", blocked, err, tc.blocked)
			}
		})
	}
}

func TestMatcherMissingFile(t *testing.T) {
	dir := t.TempDir()
	writeFilter(t, dir, "adguard.txt", "||ads.example^\n")
	_, err := newMatcher(dir)
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("newMatcher error = %v, want os.ErrNotExist", err)
	}
}

func TestEachSourceNeedsARecognizedDNSRule(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		name, adguard, hosts string
		valid                bool
	}{
		{"unknown modifier", "||ads.example^$unknownmodifier", "0.0.0.0 exact.example", false},
		{"only cosmetic", "example.com##.ads", "0.0.0.0 exact.example", false},
		{"empty hosts", "||ads.example^", "# no domains", false},
		{"single rule", "||one.example^", "0.0.0.0 exact.example", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writeFilter(t, dir, "adguard.txt", tc.adguard+"\n")
			writeFilter(t, dir, "stevenblack.txt", tc.hosts+"\n")
			m, err := newMatcher(dir)
			if err == nil {
				defer m.Close()
			}
			if (err == nil) != tc.valid {
				t.Fatalf("newMatcher error = %v, valid = %v", err, tc.valid)
			}
		})
	}
}

func writeFilter(t *testing.T, dir, name, contents string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
}
