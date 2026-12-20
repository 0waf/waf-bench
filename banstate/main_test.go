package main

import (
	"testing"

	"github.com/0waf/0waf/pkg/ban"
	"github.com/0waf/0waf/pkg/banadmin"
)

func TestGenerateManualRules(t *testing.T) {
	siteRules, err := generateManualRules(
		4096,
		ban.ScopeSite,
		"site_perf_allow",
		true,
		"127.0.0.1",
	)
	if err != nil {
		t.Fatalf("generate site rules: %v", err)
	}
	if len(siteRules) != 4096 {
		t.Fatalf("site rule count = %d, want 4096", len(siteRules))
	}
	if siteRules[0].CIDR != "127.0.0.1" || siteRules[0].Scope != ban.ScopeSite {
		t.Fatalf("unexpected match rule: %#v", siteRules[0])
	}
	if _, err := banadmin.EncodeManualSection(siteRules); err != nil {
		t.Fatalf("encode site rules: %v", err)
	}
	seen := make(map[string]bool, len(siteRules))
	for _, rule := range siteRules {
		if seen[rule.ID] {
			t.Fatalf("duplicate rule id %q", rule.ID)
		}
		seen[rule.ID] = true
		if rule.Scope == ban.ScopeSite && rule.SiteID != "site_perf_allow" {
			t.Fatalf("site rule has wrong site id: %#v", rule)
		}
	}

	globalRules, err := generateManualRules(
		8,
		ban.ScopeGlobal,
		"ignored",
		false,
		"127.0.0.1",
	)
	if err != nil {
		t.Fatalf("generate global rules: %v", err)
	}
	for _, rule := range globalRules {
		if rule.SiteID != "" || rule.Scope != ban.ScopeGlobal {
			t.Fatalf("global rule leaked site id: %#v", rule)
		}
	}
	if _, err := generateManualRules(0, ban.ScopeSite, "s", true, "127.0.0.1"); err == nil {
		t.Fatal("expected zero-count match rule error")
	}
	if _, err := generateManualRules(1, ban.ScopeSite, "", false, "127.0.0.1"); err == nil {
		t.Fatal("expected missing site id error")
	}
}

func TestGenerateRuntimeState(t *testing.T) {
	now := int64(1797613200)
	state, err := generateRuntimeState(
		ban.ScopeSite,
		"site_perf_allow",
		"127.0.0.1",
		3600,
		now,
	)
	if err != nil {
		t.Fatalf("generate runtime state: %v", err)
	}
	if state.Family != 4 || state.IP != "127.0.0.1" {
		t.Fatalf("unexpected IP state: %#v", state)
	}
	if state.BanUntilSec != now+3600 || state.DailyBanCount != 1 {
		t.Fatalf("unexpected TTL/count: %#v", state)
	}
	if _, err := banadmin.EncodeStateSection([]ban.RuntimeState{state}); err != nil {
		t.Fatalf("encode state: %v", err)
	}
	global, err := generateRuntimeState(ban.ScopeGlobal, "ignored", "127.0.0.1", 60, now)
	if err != nil {
		t.Fatalf("generate global state: %v", err)
	}
	if global.SiteID != "" || global.Scope != ban.ScopeGlobal {
		t.Fatalf("global state leaked site id: %#v", global)
	}
}

func TestSummarizeLatency(t *testing.T) {
	summary := summarizeLatency([]float64{5, 1, 4, 2, 3}, 1, 4096, 100)
	if summary.Iterations != 5 || summary.Rules != 4096 || summary.BodyBytes != 100 {
		t.Fatalf("unexpected summary metadata: %#v", summary)
	}
	if summary.MinMS != 1 || summary.MedianMS != 3 || summary.MaxMS != 5 {
		t.Fatalf("unexpected percentiles: %#v", summary)
	}
	if summary.P95MS != 5 {
		t.Fatalf("p95 = %v, want 5", summary.P95MS)
	}
}

func TestParseCounts(t *testing.T) {
	counts, err := parseCounts("1024, 4096")
	if err != nil {
		t.Fatalf("parse counts: %v", err)
	}
	if len(counts) != 2 || counts[0] != 1024 || counts[1] != 4096 {
		t.Fatalf("unexpected counts: %v", counts)
	}
	for _, value := range []string{"", "abc", "-1", "4097"} {
		if _, err := parseCounts(value); err == nil {
			t.Fatalf("invalid counts %q were accepted", value)
		}
	}
}
