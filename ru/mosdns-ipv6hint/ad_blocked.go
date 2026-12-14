package ad_blocked

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/AdguardTeam/urlfilter"
	"github.com/AdguardTeam/urlfilter/filterlist"
	"github.com/AdguardTeam/urlfilter/rules"
	"github.com/IrineSistiana/mosdns/v5/coremain"
	"github.com/IrineSistiana/mosdns/v5/pkg/query_context"
	"github.com/IrineSistiana/mosdns/v5/plugin/executable/sequence"
	"github.com/miekg/dns"
	"github.com/spf13/cobra"
)

func init() {
	sequence.MustRegMatchQuickSetup("ad_blocked", func(_ sequence.BQ, dir string) (sequence.Matcher, error) {
		return newMatcher(dir)
	})
	// Bootstrap runs before GeoSite and the upstream resolvers are configured.
	coremain.AddSubCmd(&cobra.Command{
		Use:   "check-adlists DIR",
		Short: "Validate both DNS blocklists without starting a listener.",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			m, err := newMatcher(args[0])
			if err != nil {
				return err
			}
			return m.Close()
		},
	})
}

// urlfilter silently skips invalid lines. Check each source before combining
// them so an intact hosts list cannot hide an unusable AdGuard update.
func hasDNSRule(list *filterlist.File) bool {
	scanner := list.NewScanner()
	for scanner.Scan() {
		rule, _ := scanner.Rule()
		switch r := rule.(type) {
		case *rules.HostRule:
			return len(r.Hostnames) > 0
		case *rules.NetworkRule:
			if r.IsHostLevelNetworkRule() {
				return true
			}
		}
	}
	return false
}

type matcher struct {
	engine  *urlfilter.DNSEngine
	storage *filterlist.RuleStorage
}

func newMatcher(dir string) (_ *matcher, err error) {
	if !filepath.IsAbs(dir) {
		return nil, errors.New("ad_blocked requires an absolute filter directory")
	}
	files := [...]string{"adguard.txt", "stevenblack.txt"}
	lists := make([]filterlist.Interface, 0, len(files))
	defer func() {
		if err != nil {
			for _, list := range lists {
				_ = list.Close()
			}
		}
	}()
	// The engine keeps file offsets. The updater must publish with rename so
	// the active process can continue reading the old files until restart.
	for id, name := range files {
		list, openErr := filterlist.NewFile(&filterlist.FileConfig{
			Path:           filepath.Join(dir, name),
			ID:             id + 1,
			IgnoreCosmetic: true,
		})
		if openErr != nil {
			return nil, fmt.Errorf("ad_blocked: %w", openErr)
		}
		lists = append(lists, list)
		if !hasDNSRule(list) {
			return nil, fmt.Errorf("ad_blocked: no DNS rules recognized in %s", name)
		}
	}
	storage, err := filterlist.NewRuleStorage(lists)
	if err != nil {
		return nil, fmt.Errorf("ad_blocked: %w", err)
	}
	return &matcher{engine: urlfilter.NewDNSEngine(storage), storage: storage}, nil
}

func (m *matcher) Match(_ context.Context, qCtx *query_context.Context) (bool, error) {
	var result urlfilter.DNSResult
	for _, question := range qCtx.Q().Question {
		if question.Qclass != dns.ClassINET {
			continue
		}
		result.Reset()
		matched := m.engine.MatchRequestInto(&urlfilter.DNSRequest{
			Hostname: strings.TrimSuffix(dns.CanonicalName(question.Name), "."),
			DNSType:  rules.RRType(question.Qtype),
			ClientIP: qCtx.ServerMeta.ClientAddr.Unmap(),
		}, &result)
		if matched && (result.NetworkRule == nil || !result.NetworkRule.Whitelist) {
			return true, nil
		}
	}
	return false, nil
}

func (m *matcher) Close() error {
	return m.storage.Close()
}
