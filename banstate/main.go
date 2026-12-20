// Command bantool prepares ban shared-memory state over waf_ban_sock and
// measures hot-update latency for the synthetic performance benchmark.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/0waf/0waf/pkg/ban"
	"github.com/0waf/0waf/pkg/banadmin"
)

const (
	defaultSiteID = "site_perf_allow"
	defaultIP     = "127.0.0.1"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "waf-banstate: %v\n", err)
		os.Exit(2)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("expected subcommand: setup | stats | snapshot | bench-update")
	}
	switch args[0] {
	case "setup":
		return runSetup(args[1:])
	case "stats":
		return runStats(args[1:])
	case "snapshot":
		return runSnapshot(args[1:])
	case "bench-update":
		return runBenchUpdate(args[1:])
	default:
		return fmt.Errorf("unknown subcommand %q", args[0])
	}
}

func parseScope(value string) (ban.Scope, error) {
	switch ban.Scope(strings.TrimSpace(value)) {
	case ban.ScopeSite:
		return ban.ScopeSite, nil
	case ban.ScopeGlobal:
		return ban.ScopeGlobal, nil
	default:
		return "", fmt.Errorf("scope must be site or global, got %q", value)
	}
}

func defaultPolicy(enabled bool, threshold, window int, scope ban.Scope) ban.Policy {
	return ban.Policy{
		Enabled:       enabled,
		Threshold:     threshold,
		WindowSeconds: window,
		TiersSeconds:  []int{300, 3600, 14400},
		BanScope:      scope,
	}
}

// generateManualRules creates count rules. When match is true, one rule
// matches matchIP and the remaining rules use non-matching 10.x.x.x addresses.
func generateManualRules(
	count int,
	scope ban.Scope,
	siteID string,
	match bool,
	matchIP string,
) ([]ban.Rule, error) {
	if count < 0 || count > banadmin.MaxManualRules {
		return nil, fmt.Errorf(
			"manual rule count %d is outside 0..%d",
			count,
			banadmin.MaxManualRules,
		)
	}
	if scope == ban.ScopeSite && strings.TrimSpace(siteID) == "" {
		return nil, errors.New("site scope requires site-id")
	}
	if scope == ban.ScopeGlobal {
		siteID = ""
	}
	if match && count == 0 {
		return nil, errors.New("manual-match requires at least one rule")
	}

	rules := make([]ban.Rule, 0, count)
	nonMatchCount := count
	if match {
		normalized, _, err := ban.NormalizeIP(matchIP)
		if err != nil {
			return nil, err
		}
		rules = append(rules, ban.Rule{
			ID:      "perf.manual.match",
			Scope:   scope,
			SiteID:  siteID,
			CIDR:    normalized,
			Enabled: true,
		})
		nonMatchCount--
	}
	for i := 0; i < nonMatchCount; i++ {
		cidr := fmt.Sprintf(
			"10.%d.%d.%d",
			(i>>16)&0xff,
			(i>>8)&0xff,
			i&0xff,
		)
		rules = append(rules, ban.Rule{
			ID:      fmt.Sprintf("perf.manual.%05d", i),
			Scope:   scope,
			SiteID:  siteID,
			CIDR:    cidr,
			Enabled: true,
		})
	}
	return rules, nil
}

func generateRuntimeState(
	scope ban.Scope,
	siteID string,
	ip string,
	ttlSeconds int64,
	nowUnix int64,
) (ban.RuntimeState, error) {
	if ttlSeconds <= 0 {
		return ban.RuntimeState{}, errors.New("auto-ttl must be greater than zero")
	}
	normalized, family, err := ban.NormalizeIP(ip)
	if err != nil {
		return ban.RuntimeState{}, err
	}
	if scope == ban.ScopeSite && strings.TrimSpace(siteID) == "" {
		return ban.RuntimeState{}, errors.New("site scope requires auto-site-id")
	}
	if scope == ban.ScopeGlobal {
		siteID = ""
	}
	return ban.RuntimeState{
		Scope:                 scope,
		SiteID:                siteID,
		IP:                    normalized,
		Family:                family,
		DayKey:                ban.DayKeyFromUnix(nowUnix),
		DailyBanCount:         1,
		TierIndex:             0,
		BanUntilSec:           nowUnix + ttlSeconds,
		OffenseWindowStartSec: nowUnix,
		OffenseCount:          0,
		LastTriggerSec:        nowUnix,
	}, nil
}

type statsOutput struct {
	ProtocolVersion uint32 `json:"protocol_version"`
	ZoneEpoch       uint64 `json:"zone_epoch"`
	Revision        uint64 `json:"revision"`
	FullCount       uint64 `json:"full_count"`
	ManualCount     uint64 `json:"manual_count"`
	ManualCapacity  uint64 `json:"manual_capacity"`
	AutoEntries     uint64 `json:"auto_entries"`
	AutoCapacity    uint64 `json:"auto_capacity"`
	PolicyEnabled   bool   `json:"policy_enabled"`
	PolicyScope     string `json:"policy_scope"`
}

func statsFrom(s banadmin.Stats) statsOutput {
	return statsOutput{
		ProtocolVersion: s.ProtocolVersion,
		ZoneEpoch:       s.ZoneEpoch,
		Revision:        s.Revision,
		FullCount:       s.FullCount,
		ManualCount:     s.ManualCount,
		ManualCapacity:  s.ManualCapacity,
		AutoEntries:     s.AutoEntries,
		AutoCapacity:    s.AutoCapacity,
		PolicyEnabled:   s.PolicyEnabled,
		PolicyScope:     string(s.PolicyScope),
	}
}

func printJSON(value any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(value)
}

func runSetup(args []string) error {
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	socket := fs.String("socket", "", "ban admin Unix socket path")
	manualCount := fs.Int("manual-count", 0, "manual rule count")
	manualScopeRaw := fs.String("manual-scope", "site", "manual rule scope")
	manualSiteID := fs.String("manual-site-id", defaultSiteID, "manual site id")
	manualMatch := fs.Bool("manual-match", false, "include one 127.0.0.1 match rule")
	policyEnabled := fs.Bool("policy-enabled", false, "enable auto-ban policy")
	policyThreshold := fs.Int("policy-threshold", 10, "auto-ban threshold")
	policyWindow := fs.Int("policy-window", 120, "auto-ban window seconds")
	policyScopeRaw := fs.String("policy-scope", "site", "auto-ban policy scope")
	autoHit := fs.String("auto-hit", "none", "pre-seeded automatic ban: none|site|global")
	autoSiteID := fs.String("auto-site-id", defaultSiteID, "auto-ban site id")
	autoIP := fs.String("auto-ip", defaultIP, "auto-ban IP")
	autoTTL := fs.Int64("auto-ttl", 3600, "auto-ban remaining TTL seconds")
	nowUnix := fs.Int64("now", 0, "fixed Unix time for tests (0 uses current time)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %s", strings.Join(fs.Args(), " "))
	}
	if strings.TrimSpace(*socket) == "" {
		return errors.New("--socket is required")
	}
	manualScope, err := parseScope(*manualScopeRaw)
	if err != nil {
		return err
	}
	policyScope, err := parseScope(*policyScopeRaw)
	if err != nil {
		return err
	}
	rules, err := generateManualRules(
		*manualCount,
		manualScope,
		*manualSiteID,
		*manualMatch,
		defaultIP,
	)
	if err != nil {
		return err
	}
	policy := defaultPolicy(
		*policyEnabled,
		*policyThreshold,
		*policyWindow,
		policyScope,
	)
	if err := ban.ValidatePolicy(policy); err != nil {
		return err
	}
	var state *ban.RuntimeState
	switch strings.TrimSpace(*autoHit) {
	case "none":
	case "site", "global":
		stateScope, _ := parseScope(*autoHit)
		now := *nowUnix
		if now == 0 {
			now = time.Now().Unix()
		}
		generated, err := generateRuntimeState(
			stateScope,
			*autoSiteID,
			*autoIP,
			*autoTTL,
			now,
		)
		if err != nil {
			return err
		}
		state = &generated
	default:
		return fmt.Errorf("auto-hit must be none, site, or global, got %q", *autoHit)
	}
	if state != nil && !*policyEnabled {
		return errors.New("auto-hit requires --policy-enabled=true")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client := banadmin.NewClient(*socket)

	// Disable the policy first so the data plane clears prior automatic bans.
	disabled := defaultPolicy(false, 10, 120, ban.ScopeSite)
	if _, err := client.ReplaceAutoPolicy(ctx, disabled); err != nil {
		return fmt.Errorf("clear auto policy: %w", err)
	}
	if _, err := client.ReplaceManualRules(ctx, rules); err != nil {
		return fmt.Errorf("replace manual rules: %w", err)
	}
	if *policyEnabled {
		if _, err := client.ReplaceAutoPolicy(ctx, policy); err != nil {
			return fmt.Errorf("replace auto policy: %w", err)
		}
	}
	if state != nil {
		if _, err := client.RestoreRuntimeStates(
			ctx,
			[]ban.RuntimeState{*state},
		); err != nil {
			return fmt.Errorf("restore runtime state: %w", err)
		}
	}
	stats, err := client.Hello(ctx)
	if err != nil {
		return fmt.Errorf("read ban stats: %w", err)
	}
	return printJSON(statsFrom(stats))
}

func runStats(args []string) error {
	fs := flag.NewFlagSet("stats", flag.ContinueOnError)
	socket := fs.String("socket", "", "ban admin Unix socket path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %s", strings.Join(fs.Args(), " "))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stats, err := banadmin.NewClient(*socket).Hello(ctx)
	if err != nil {
		return err
	}
	return printJSON(statsFrom(stats))
}

type snapshotEntry struct {
	Scope         string `json:"scope"`
	SiteID        string `json:"site_id,omitempty"`
	SiteHash      uint64 `json:"site_hash"`
	Family        uint8  `json:"family"`
	IP            string `json:"ip"`
	DailyBanCount uint32 `json:"daily_ban_count"`
	TierIndex     uint32 `json:"tier_index"`
	OffenseCount  uint32 `json:"offense_count"`
	BanUntilSec   uint64 `json:"ban_until_sec"`
}

func runSnapshot(args []string) error {
	fs := flag.NewFlagSet("snapshot", flag.ContinueOnError)
	socket := fs.String("socket", "", "ban admin Unix socket path")
	siteID := fs.String("site-id", defaultSiteID, "site id to resolve site hashes")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %s", strings.Join(fs.Args(), " "))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client := banadmin.NewClient(*socket)
	targetHash := banadmin.SiteHash(*siteID)
	var entries []snapshotEntry
	var cursor uint32
	for {
		page, _, err := client.SnapshotState(ctx, cursor, 500)
		if err != nil {
			return err
		}
		for _, entry := range page.Entries {
			item := snapshotEntry{
				Scope:         string(entry.Scope),
				SiteHash:      entry.SiteHash,
				Family:        entry.Family,
				IP:            entry.IP,
				DailyBanCount: entry.DailyBanCount,
				TierIndex:     entry.TierIndex,
				OffenseCount:  entry.OffenseCount,
				BanUntilSec:   entry.BanUntilSec,
			}
			if entry.Scope == ban.ScopeSite && entry.SiteHash == targetHash {
				item.SiteID = *siteID
			}
			entries = append(entries, item)
		}
		if page.Next == 0 || page.Next <= cursor {
			break
		}
		cursor = page.Next
	}
	return printJSON(entries)
}

type latencySummary struct {
	Iterations int       `json:"iterations"`
	Warmup     int       `json:"warmup"`
	Rules      int       `json:"rules,omitempty"`
	BodyBytes  int       `json:"body_bytes,omitempty"`
	MinMS      float64   `json:"min_ms"`
	MedianMS   float64   `json:"median_ms"`
	MeanMS     float64   `json:"mean_ms"`
	P95MS      float64   `json:"p95_ms"`
	MaxMS      float64   `json:"max_ms"`
	SamplesMS  []float64 `json:"samples_ms"`
}

func summarizeLatency(
	samples []float64,
	warmup int,
	rules int,
	bodyBytes int,
) latencySummary {
	out := latencySummary{
		Iterations: len(samples),
		Warmup:     warmup,
		Rules:      rules,
		BodyBytes:  bodyBytes,
		SamplesMS:  append([]float64(nil), samples...),
	}
	if len(samples) == 0 {
		return out
	}
	sorted := append([]float64(nil), samples...)
	sort.Float64s(sorted)
	sum := 0.0
	for _, sample := range samples {
		sum += sample
	}
	p95Index := int(math.Ceil(0.95*float64(len(sorted)))) - 1
	if p95Index < 0 {
		p95Index = 0
	}
	if p95Index >= len(sorted) {
		p95Index = len(sorted) - 1
	}
	out.MinMS = sorted[0]
	out.MedianMS = sorted[len(sorted)/2]
	out.MeanMS = sum / float64(len(samples))
	out.P95MS = sorted[p95Index]
	out.MaxMS = sorted[len(sorted)-1]
	return out
}

func measureCall(iterations int, call func() error) ([]float64, error) {
	samples := make([]float64, 0, iterations)
	for i := 0; i < iterations; i++ {
		start := time.Now()
		if err := call(); err != nil {
			return nil, err
		}
		samples = append(samples, float64(time.Since(start).Nanoseconds())/1e6)
	}
	return samples, nil
}

func parseCounts(raw string) ([]int, error) {
	parts := strings.Split(raw, ",")
	counts := make([]int, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		value, err := strconv.Atoi(part)
		if err != nil {
			return nil, fmt.Errorf("invalid count %q: %w", part, err)
		}
		if value < 0 || value > banadmin.MaxManualRules {
			return nil, fmt.Errorf(
				"count %d is outside 0..%d",
				value,
				banadmin.MaxManualRules,
			)
		}
		counts = append(counts, value)
	}
	if len(counts) == 0 {
		return nil, errors.New("manual-counts must not be empty")
	}
	return counts, nil
}

func runBenchUpdate(args []string) error {
	fs := flag.NewFlagSet("bench-update", flag.ContinueOnError)
	socket := fs.String("socket", "", "ban admin Unix socket path")
	countsRaw := fs.String("manual-counts", "1024,4096", "comma-separated rule counts")
	iterations := fs.Int("iterations", 10, "measured iterations")
	warmup := fs.Int("warmup", 1, "warmup iterations per operation")
	policyIterations := fs.Int("policy-iterations", 10, "policy update iterations")
	siteID := fs.String("site-id", defaultSiteID, "site id for manual rules")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %s", strings.Join(fs.Args(), " "))
	}
	if *iterations < 1 {
		return errors.New("--iterations must be at least 1")
	}
	if *warmup < 0 {
		return errors.New("--warmup must not be negative")
	}
	counts, err := parseCounts(*countsRaw)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	client := banadmin.NewClient(*socket)
	results := make(map[string]latencySummary)

	for _, count := range counts {
		rules, err := generateManualRules(
			count,
			ban.ScopeSite,
			*siteID,
			false,
			defaultIP,
		)
		if err != nil {
			return err
		}
		body, err := banadmin.EncodeManualSection(rules)
		if err != nil {
			return err
		}
		for i := 0; i < *warmup; i++ {
			if _, err := client.ReplaceManualRules(ctx, rules); err != nil {
				return err
			}
		}
		samples, err := measureCall(*iterations, func() error {
			_, err := client.ReplaceManualRules(ctx, rules)
			return err
		})
		if err != nil {
			return err
		}
		results[fmt.Sprintf("manual_%d", count)] = summarizeLatency(
			samples,
			*warmup,
			count,
			len(body),
		)
	}

	policy := defaultPolicy(false, 10, 120, ban.ScopeSite)
	if _, err := banadmin.EncodePolicy(policy); err != nil {
		return err
	}
	for i := 0; i < *warmup; i++ {
		if _, err := client.ReplaceAutoPolicy(ctx, policy); err != nil {
			return err
		}
	}
	if *policyIterations > 0 {
		samples, err := measureCall(*policyIterations, func() error {
			_, err := client.ReplaceAutoPolicy(ctx, policy)
			return err
		})
		if err != nil {
			return err
		}
		results["policy"] = summarizeLatency(samples, *warmup, 0, banadmin.PolicyWireBytes)
	}
	return printJSON(results)
}
