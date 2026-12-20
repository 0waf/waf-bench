package main

import (
	"math"
	"sort"
	"strconv"
)

// LatencyStats summarizes valid HTTP response latencies in milliseconds.
type LatencyStats struct {
	Count  int     `json:"count"`
	MinMS  float64 `json:"min"`
	MeanMS float64 `json:"mean"`
	P50MS  float64 `json:"p50"`
	P95MS  float64 `json:"p95"`
	P99MS  float64 `json:"p99"`
	MaxMS  float64 `json:"max"`
}

// Metrics is one scope/basis classification table.
//
// For basis=conservative, unresolved requests are included in the denominators
// as non-block (black unresolved => FN, white unresolved => TN). For
// basis=valid_response_only, unresolved requests are excluded from the
// denominators. Unresolved always reports the unresolved count inside the
// scope before the valid-response-only exclusion.
type Metrics struct {
	Scope         string  `json:"scope"`
	Basis         string  `json:"basis"`
	Total         int     `json:"total"`
	Black         int     `json:"black"`
	White         int     `json:"white"`
	TP            int     `json:"tp"`
	FN            int     `json:"fn"`
	FP            int     `json:"fp"`
	TN            int     `json:"tn"`
	Unresolved    int     `json:"unresolved"`
	DetectionRate float64 `json:"detection_rate"`
	FPRate        float64 `json:"fp_rate"`
	Accuracy      float64 `json:"accuracy"`
}

type MetricsSet struct {
	Conservative      Metrics `json:"conservative"`
	ValidResponseOnly Metrics `json:"valid_response_only"`
}

type RunMetrics struct {
	Full      MetricsSet `json:"full"`
	Effective MetricsSet `json:"effective"`
}

type EffectiveExclusion struct {
	ID   string `json:"id"`
	Code string `json:"code"`
}

type EffectiveExclusions struct {
	ExcludedBlack      int                  `json:"excluded_black"`
	ExclusionBreakdown map[string]int       `json:"exclusion_breakdown"`
	Exclusions         []EffectiveExclusion `json:"exclusions"`
}

type ErrorSample struct {
	ID     string `json:"id,omitempty"`
	Kind   string `json:"kind"`
	Detail string `json:"detail"`
}

type StatusSample struct {
	ID     string `json:"id"`
	Status int    `json:"status"`
}

// SampleOutcome is the per-sample result retained during one full-corpus run.
// Per-sample outcomes are summarized rather than serialized in full.
type SampleOutcome struct {
	ID            string
	Label         string
	Method        string
	ExclusionCode string
	Completed     bool
	Status        int
	ErrorKind     string
	ErrorDetail   string
	LatencyNS     int64
}

type RunSummary struct {
	Run                      int                  `json:"run"`
	Warmup                   bool                 `json:"warmup"`
	Attempted                int                  `json:"attempted"`
	Completed                int                  `json:"completed"`
	Errors                   int                  `json:"errors"`
	TimeoutCount             int                  `json:"timeout_count"`
	HitClientTimeout         bool                 `json:"hit_client_timeout"`
	ElapsedSeconds           float64              `json:"elapsed_seconds"`
	RequestsPerSec           float64              `json:"requests_per_sec"`
	AttemptsPerSec           float64              `json:"attempts_per_sec"`
	ConnectionsOpened        int64                `json:"connections_opened"`
	StatusCounts             map[string]int       `json:"status_counts"`
	WAFBlockCount            int                  `json:"waf_block_count"`
	NonBlockValidCount       int                  `json:"non_block_valid_count"`
	ErrorsByKind             map[string]int       `json:"errors_by_kind"`
	ErrorSamples             []ErrorSample        `json:"error_samples,omitempty"`
	EffectiveBlackMissed     []string             `json:"effective_black_missed,omitempty"`
	NonstandardStatusSamples []StatusSample       `json:"nonstandard_status_samples,omitempty"`
	LatencyMS                LatencyStats         `json:"latency_ms"`
	Metrics                  RunMetrics           `json:"metrics"`
	EffectiveExclusions      *EffectiveExclusions `json:"effective_exclusions,omitempty"`
}

type Aggregate struct {
	MeasuredRuns         int     `json:"measured_runs"`
	MedianRPS            float64 `json:"median_rps"`
	MinRPS               float64 `json:"min_rps"`
	MaxRPS               float64 `json:"max_rps"`
	MeanRPS              float64 `json:"mean_rps"`
	MedianElapsedSeconds float64 `json:"median_elapsed_seconds"`
}

const maxDetailSamplesInSummary = 20

func isWAFBlockStatus(status int) bool {
	return status == 403
}

func ratio(numerator, denominator int) float64 {
	if denominator == 0 {
		return 0
	}
	return float64(numerator) / float64(denominator)
}

func percentileMS(sorted []int64, percentile float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	rank := int(math.Ceil(percentile * float64(len(sorted))))
	if rank < 1 {
		rank = 1
	}
	if rank > len(sorted) {
		rank = len(sorted)
	}
	return float64(sorted[rank-1]) / 1e6
}

func summarizeLatencies(latenciesNS []int64) LatencyStats {
	if len(latenciesNS) == 0 {
		return LatencyStats{}
	}
	sorted := append([]int64(nil), latenciesNS...)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i] < sorted[j]
	})
	var sum int64
	for _, latency := range sorted {
		sum += latency
	}
	return LatencyStats{
		Count:  len(sorted),
		MinMS:  float64(sorted[0]) / 1e6,
		MeanMS: float64(sum) / float64(len(sorted)) / 1e6,
		P50MS:  percentileMS(sorted, 0.50),
		P95MS:  percentileMS(sorted, 0.95),
		P99MS:  percentileMS(sorted, 0.99),
		MaxMS:  float64(sorted[len(sorted)-1]) / 1e6,
	}
}

func computeMetrics(outcomes []SampleOutcome, scope, basis string) Metrics {
	effective := scope == "effective"
	validOnly := basis == "valid_response_only"
	result := Metrics{Scope: scope, Basis: basis}
	for _, outcome := range outcomes {
		if effective && outcome.Label == labelBlack && outcome.ExclusionCode != "" {
			continue
		}
		if !outcome.Completed {
			result.Unresolved++
		}
		if validOnly && !outcome.Completed {
			continue
		}
		blocked := outcome.Completed && isWAFBlockStatus(outcome.Status)
		if outcome.Label == labelBlack {
			result.Black++
			if blocked {
				result.TP++
			} else {
				result.FN++
			}
		} else {
			result.White++
			if blocked {
				result.FP++
			} else {
				result.TN++
			}
		}
	}
	result.Total = result.Black + result.White
	result.DetectionRate = ratio(result.TP, result.TP+result.FN)
	result.FPRate = ratio(result.FP, result.FP+result.TN)
	result.Accuracy = ratio(result.TP+result.TN, result.Total)
	return result
}

func computeRunMetrics(outcomes []SampleOutcome) RunMetrics {
	return RunMetrics{
		Full: MetricsSet{
			Conservative:      computeMetrics(outcomes, "full", "conservative"),
			ValidResponseOnly: computeMetrics(outcomes, "full", "valid_response_only"),
		},
		Effective: MetricsSet{
			Conservative:      computeMetrics(outcomes, "effective", "conservative"),
			ValidResponseOnly: computeMetrics(outcomes, "effective", "valid_response_only"),
		},
	}
}

func computeEffectiveExclusions(outcomes []SampleOutcome) *EffectiveExclusions {
	result := &EffectiveExclusions{
		ExclusionBreakdown: map[string]int{
			exclusionMissingBodyFraming: 0,
			exclusionURLFragment:        0,
		},
	}
	for _, outcome := range outcomes {
		if outcome.Label != labelBlack || outcome.ExclusionCode == "" {
			continue
		}
		result.Exclusions = append(result.Exclusions, EffectiveExclusion{
			ID:   outcome.ID,
			Code: outcome.ExclusionCode,
		})
		result.ExclusionBreakdown[outcome.ExclusionCode]++
	}
	sort.Slice(result.Exclusions, func(i, j int) bool {
		if result.Exclusions[i].ID != result.Exclusions[j].ID {
			return result.Exclusions[i].ID < result.Exclusions[j].ID
		}
		return result.Exclusions[i].Code < result.Exclusions[j].Code
	})
	result.ExcludedBlack = len(result.Exclusions)
	return result
}

func summarizeFreshRun(
	outcomes []SampleOutcome,
	elapsedSeconds float64,
	runNumber int,
	warmup bool,
) RunSummary {
	summary := RunSummary{
		Run:                 runNumber,
		Warmup:              warmup,
		Attempted:           len(outcomes),
		StatusCounts:        make(map[string]int),
		ErrorsByKind:        make(map[string]int),
		EffectiveExclusions: computeEffectiveExclusions(outcomes),
		Metrics:             computeRunMetrics(outcomes),
	}
	latenciesNS := make([]int64, 0, len(outcomes))
	for _, outcome := range outcomes {
		if outcome.Completed {
			summary.Completed++
			summary.StatusCounts[strconv.Itoa(outcome.Status)]++
			latenciesNS = append(latenciesNS, outcome.LatencyNS)
			if outcome.Status != 200 && outcome.Status != 403 &&
				len(summary.NonstandardStatusSamples) < maxDetailSamplesInSummary {
				summary.NonstandardStatusSamples = append(
					summary.NonstandardStatusSamples,
					StatusSample{ID: outcome.ID, Status: outcome.Status},
				)
			}
			if outcome.Label == labelBlack && outcome.ExclusionCode == "" &&
				!isWAFBlockStatus(outcome.Status) &&
				len(summary.EffectiveBlackMissed) < maxDetailSamplesInSummary {
				summary.EffectiveBlackMissed = append(summary.EffectiveBlackMissed, outcome.ID)
			}
			continue
		}
		summary.Errors++
		kind := outcome.ErrorKind
		if kind == "" {
			kind = "unknown"
		}
		summary.ErrorsByKind[kind]++
		if len(summary.ErrorSamples) < maxDetailSamplesInSummary {
			summary.ErrorSamples = append(summary.ErrorSamples, ErrorSample{
				ID:     outcome.ID,
				Kind:   kind,
				Detail: outcome.ErrorDetail,
			})
		}
		if outcome.Label == labelBlack && outcome.ExclusionCode == "" &&
			len(summary.EffectiveBlackMissed) < maxDetailSamplesInSummary {
			summary.EffectiveBlackMissed = append(summary.EffectiveBlackMissed, outcome.ID)
		}
	}
	summary.TimeoutCount = summary.ErrorsByKind["timeout"]
	summary.HitClientTimeout = summary.TimeoutCount > 0
	summary.WAFBlockCount = summary.StatusCounts["403"]
	summary.NonBlockValidCount = summary.Completed - summary.WAFBlockCount
	summary.LatencyMS = summarizeLatencies(latenciesNS)
	if elapsedSeconds > 0 {
		summary.ElapsedSeconds = elapsedSeconds
		summary.RequestsPerSec = float64(summary.Completed) / elapsedSeconds
		summary.AttemptsPerSec = float64(summary.Attempted) / elapsedSeconds
	}
	return summary
}

func medianFloat64(values []float64) float64 {
	if len(values) == 0 {
		return 0
	}
	sorted := append([]float64(nil), values...)
	sort.Float64s(sorted)
	mid := len(sorted) / 2
	if len(sorted)%2 == 1 {
		return sorted[mid]
	}
	return (sorted[mid-1] + sorted[mid]) / 2
}

func aggregateRuns(runs []RunSummary) Aggregate {
	if len(runs) == 0 {
		return Aggregate{}
	}
	rps := make([]float64, 0, len(runs))
	elapsed := make([]float64, 0, len(runs))
	var sumRPS float64
	for _, run := range runs {
		rps = append(rps, run.RequestsPerSec)
		elapsed = append(elapsed, run.ElapsedSeconds)
		sumRPS += run.RequestsPerSec
	}
	sortedRPS := append([]float64(nil), rps...)
	sort.Float64s(sortedRPS)
	return Aggregate{
		MeasuredRuns:         len(runs),
		MedianRPS:            medianFloat64(rps),
		MinRPS:               sortedRPS[0],
		MaxRPS:               sortedRPS[len(sortedRPS)-1],
		MeanRPS:              sumRPS / float64(len(rps)),
		MedianElapsedSeconds: medianFloat64(elapsed),
	}
}
