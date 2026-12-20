package main

import (
	"math"
	"testing"
)

func almostEqual(a, b float64) bool {
	return math.Abs(a-b) < 1e-9
}

func testOutcomes() []SampleOutcome {
	return []SampleOutcome{
		{ID: "b1.black", Label: labelBlack, Completed: true, Status: 403, LatencyNS: 10_000_000},
		{
			ID:            "b2.black",
			Label:         labelBlack,
			Completed:     true,
			Status:        200,
			ExclusionCode: exclusionMissingBodyFraming,
			LatencyNS:     20_000_000,
		},
		{
			ID:        "b3.black",
			Label:     labelBlack,
			Completed: false,
			ErrorKind: "timeout",
		},
		{
			ID:            "b4.black",
			Label:         labelBlack,
			Completed:     true,
			Status:        200,
			ExclusionCode: exclusionURLFragment,
			LatencyNS:     30_000_000,
		},
		{ID: "w1.white", Label: labelWhite, Completed: true, Status: 403, LatencyNS: 40_000_000},
		{ID: "w2.white", Label: labelWhite, Completed: true, Status: 200, LatencyNS: 50_000_000},
		{
			ID:        "w3.white",
			Label:     labelWhite,
			Completed: false,
			ErrorKind: "connection_reset",
		},
	}
}

func TestComputeMetrics(t *testing.T) {
	t.Parallel()
	outcomes := testOutcomes()

	fullConservative := computeMetrics(outcomes, "full", "conservative")
	if fullConservative.Total != 7 || fullConservative.Black != 4 || fullConservative.White != 3 ||
		fullConservative.TP != 1 || fullConservative.FN != 3 ||
		fullConservative.FP != 1 || fullConservative.TN != 2 ||
		fullConservative.Unresolved != 2 {
		t.Fatalf("full conservative = %+v", fullConservative)
	}
	if !almostEqual(fullConservative.DetectionRate, 0.25) ||
		!almostEqual(fullConservative.FPRate, 1.0/3.0) ||
		!almostEqual(fullConservative.Accuracy, 3.0/7.0) {
		t.Fatalf("full conservative rates = %+v", fullConservative)
	}

	fullValidOnly := computeMetrics(outcomes, "full", "valid_response_only")
	if fullValidOnly.Total != 5 || fullValidOnly.Black != 3 || fullValidOnly.White != 2 ||
		fullValidOnly.TP != 1 || fullValidOnly.FN != 2 ||
		fullValidOnly.FP != 1 || fullValidOnly.TN != 1 ||
		fullValidOnly.Unresolved != 2 {
		t.Fatalf("full valid-only = %+v", fullValidOnly)
	}
	if !almostEqual(fullValidOnly.DetectionRate, 1.0/3.0) ||
		!almostEqual(fullValidOnly.FPRate, 0.5) ||
		!almostEqual(fullValidOnly.Accuracy, 0.4) {
		t.Fatalf("full valid-only rates = %+v", fullValidOnly)
	}

	effectiveConservative := computeMetrics(outcomes, "effective", "conservative")
	if effectiveConservative.Total != 5 || effectiveConservative.Black != 2 ||
		effectiveConservative.White != 3 || effectiveConservative.TP != 1 ||
		effectiveConservative.FN != 1 || effectiveConservative.FP != 1 ||
		effectiveConservative.TN != 2 || effectiveConservative.Unresolved != 2 {
		t.Fatalf("effective conservative = %+v", effectiveConservative)
	}
	if !almostEqual(effectiveConservative.DetectionRate, 0.5) ||
		!almostEqual(effectiveConservative.FPRate, 1.0/3.0) ||
		!almostEqual(effectiveConservative.Accuracy, 3.0/5.0) {
		t.Fatalf("effective conservative rates = %+v", effectiveConservative)
	}

	effectiveValidOnly := computeMetrics(outcomes, "effective", "valid_response_only")
	if effectiveValidOnly.Total != 3 || effectiveValidOnly.Black != 1 ||
		effectiveValidOnly.White != 2 || effectiveValidOnly.TP != 1 ||
		effectiveValidOnly.FN != 0 || effectiveValidOnly.FP != 1 ||
		effectiveValidOnly.TN != 1 || effectiveValidOnly.Unresolved != 2 {
		t.Fatalf("effective valid-only = %+v", effectiveValidOnly)
	}
	if !almostEqual(effectiveValidOnly.DetectionRate, 1.0) ||
		!almostEqual(effectiveValidOnly.FPRate, 0.5) ||
		!almostEqual(effectiveValidOnly.Accuracy, 2.0/3.0) {
		t.Fatalf("effective valid-only rates = %+v", effectiveValidOnly)
	}
}

func TestComputeMetricsZeroDenominators(t *testing.T) {
	t.Parallel()
	if got := computeMetrics(nil, "full", "conservative"); got != (Metrics{
		Scope: "full",
		Basis: "conservative",
	}) {
		t.Fatalf("empty metrics = %+v, want zero metrics with scope/basis", got)
	}
	onlyBlack := []SampleOutcome{
		{ID: "b.black", Label: labelBlack, Completed: true, Status: 403},
	}
	got := computeMetrics(onlyBlack, "full", "conservative")
	if got.FPRate != 0 || got.DetectionRate != 1 || got.Accuracy != 1 {
		t.Fatalf("only-black metrics = %+v", got)
	}
	onlyWhite := []SampleOutcome{
		{ID: "w.white", Label: labelWhite, Completed: true, Status: 200},
	}
	got = computeMetrics(onlyWhite, "full", "conservative")
	if got.DetectionRate != 0 || got.FPRate != 0 || got.Accuracy != 1 {
		t.Fatalf("only-white metrics = %+v", got)
	}
}

func TestStatusClassification(t *testing.T) {
	t.Parallel()
	if !isWAFBlockStatus(403) {
		t.Fatal("403 must classify as WAF block")
	}
	for _, status := range []int{200, 204, 301, 400, 404, 413, 414, 429, 500, 503} {
		if isWAFBlockStatus(status) {
			t.Errorf("status %d unexpectedly classified as WAF block", status)
		}
	}
}

func TestSummarizeLatencies(t *testing.T) {
	t.Parallel()
	var latencies []int64
	for i := int64(1); i <= 100; i++ {
		latencies = append(latencies, i*1_000_000)
	}
	stats := summarizeLatencies(latencies)
	if stats.Count != 100 {
		t.Fatalf("count = %d, want 100", stats.Count)
	}
	if stats.P50MS != 50 || stats.P95MS != 95 || stats.P99MS != 99 {
		t.Fatalf("percentiles = p50:%v p95:%v p99:%v, want 50/95/99",
			stats.P50MS, stats.P95MS, stats.P99MS)
	}
	if stats.MeanMS != 50.5 || stats.MinMS != 1 || stats.MaxMS != 100 {
		t.Fatalf("mean/min/max = %+v, want 50.5/1/100", stats)
	}
	if got := percentileMS([]int64{1_000_000, 2_000_000, 3_000_000, 4_000_000}, 0.95); got != 4 {
		t.Fatalf("p95 of 4 samples = %v, want 4", got)
	}
	if got := summarizeLatencies(nil); got != (LatencyStats{}) {
		t.Fatalf("empty latency stats = %+v, want zero", got)
	}
}

func TestComputeFreshRunSummary(t *testing.T) {
	t.Parallel()
	outcomes := testOutcomes()
	summary := summarizeFreshRun(outcomes, 2.0, 3, false)
	if summary.Run != 3 || summary.Warmup {
		t.Fatalf("run metadata = %+v", summary)
	}
	if summary.Attempted != 7 || summary.Completed != 5 || summary.Errors != 2 {
		t.Fatalf("counts = %+v", summary)
	}
	if !summary.HitClientTimeout || summary.TimeoutCount != 1 {
		t.Fatalf("timeout summary = %+v", summary)
	}
	if summary.StatusCounts["403"] != 2 || summary.StatusCounts["200"] != 3 {
		t.Fatalf("status counts = %v", summary.StatusCounts)
	}
	if summary.WAFBlockCount != 2 || summary.NonBlockValidCount != 3 {
		t.Fatalf("block/nonblock = %d/%d, want 2/3", summary.WAFBlockCount, summary.NonBlockValidCount)
	}
	if summary.ErrorsByKind["timeout"] != 1 || summary.ErrorsByKind["connection_reset"] != 1 {
		t.Fatalf("errors by kind = %v", summary.ErrorsByKind)
	}
	if summary.RequestsPerSec != 2.5 || summary.AttemptsPerSec != 3.5 {
		t.Fatalf("rps = %.3f attempts = %.3f, want 2.5/3.5", summary.RequestsPerSec, summary.AttemptsPerSec)
	}
	if summary.LatencyMS.Count != 5 || summary.LatencyMS.MinMS != 10 || summary.LatencyMS.MaxMS != 50 {
		t.Fatalf("latency = %+v", summary.LatencyMS)
	}
	if summary.EffectiveExclusions == nil || summary.EffectiveExclusions.ExcludedBlack != 2 {
		t.Fatalf("effective exclusions = %+v", summary.EffectiveExclusions)
	}
	if summary.EffectiveExclusions.ExclusionBreakdown[exclusionMissingBodyFraming] != 1 ||
		summary.EffectiveExclusions.ExclusionBreakdown[exclusionURLFragment] != 1 {
		t.Fatalf("exclusion breakdown = %v", summary.EffectiveExclusions.ExclusionBreakdown)
	}
	if len(summary.EffectiveExclusions.Exclusions) != 2 ||
		summary.EffectiveExclusions.Exclusions[0].ID != "b2.black" ||
		summary.EffectiveExclusions.Exclusions[1].ID != "b4.black" {
		t.Fatalf("exclusions = %+v", summary.EffectiveExclusions.Exclusions)
	}
	if len(summary.EffectiveBlackMissed) != 1 || summary.EffectiveBlackMissed[0] != "b3.black" {
		t.Fatalf("effective black missed = %v, want [b3.black]", summary.EffectiveBlackMissed)
	}
}

func TestErrorSamplesBoundedAndDeterministic(t *testing.T) {
	t.Parallel()
	outcomes := make([]SampleOutcome, 30)
	for i := range outcomes {
		outcomes[i] = SampleOutcome{
			ID:          "sample-" + string(rune('a'+i%26)) + "-" + string(rune('0'+i/26)),
			Label:       labelWhite,
			Completed:   false,
			ErrorKind:   "eof",
			ErrorDetail: "closed",
		}
	}
	summary := summarizeFreshRun(outcomes, 1.0, 1, false)
	if len(summary.ErrorSamples) != maxDetailSamplesInSummary {
		t.Fatalf("error samples = %d, want %d", len(summary.ErrorSamples), maxDetailSamplesInSummary)
	}
	if summary.Completed != 0 || summary.Errors != 30 || summary.RequestsPerSec != 0 {
		t.Fatalf("summary with all errors = %+v", summary)
	}
}

func TestNonstandardStatusAndEffectiveMissedBounded(t *testing.T) {
	t.Parallel()
	outcomes := make([]SampleOutcome, 0, 26)
	outcomes = append(outcomes, SampleOutcome{
		ID:        "miss.black",
		Label:     labelBlack,
		Completed: true,
		Status:    400,
	})
	for i := 0; i < 25; i++ {
		outcomes = append(outcomes, SampleOutcome{
			ID:        "white-" + string(rune('a'+i%26)) + "-" + string(rune('0'+i/26)),
			Label:     labelWhite,
			Completed: true,
			Status:    400,
		})
	}
	summary := summarizeFreshRun(outcomes, 1.0, 1, false)
	if len(summary.NonstandardStatusSamples) != maxDetailSamplesInSummary {
		t.Fatalf("nonstandard status samples = %d, want %d",
			len(summary.NonstandardStatusSamples), maxDetailSamplesInSummary)
	}
	if summary.NonstandardStatusSamples[0].ID != "miss.black" ||
		summary.NonstandardStatusSamples[0].Status != 400 {
		t.Fatalf("first nonstandard status = %+v", summary.NonstandardStatusSamples[0])
	}
	if len(summary.EffectiveBlackMissed) != 1 ||
		summary.EffectiveBlackMissed[0] != "miss.black" {
		t.Fatalf("effective black missed = %v", summary.EffectiveBlackMissed)
	}
}

func TestMedianAndAggregate(t *testing.T) {
	t.Parallel()
	if got := medianFloat64(nil); got != 0 {
		t.Fatalf("median(nil) = %v", got)
	}
	if got := medianFloat64([]float64{3, 1, 2}); got != 2 {
		t.Fatalf("median(3,1,2) = %v, want 2", got)
	}
	if got := medianFloat64([]float64{4, 1, 3, 2}); got != 2.5 {
		t.Fatalf("median(4,1,3,2) = %v, want 2.5", got)
	}
	runs := []RunSummary{
		{RequestsPerSec: 100, ElapsedSeconds: 2.0},
		{RequestsPerSec: 300, ElapsedSeconds: 1.0},
		{RequestsPerSec: 200, ElapsedSeconds: 3.0},
	}
	agg := aggregateRuns(runs)
	if agg.MeasuredRuns != 3 || agg.MedianRPS != 200 ||
		agg.MinRPS != 100 || agg.MaxRPS != 300 || agg.MeanRPS != 200 ||
		agg.MedianElapsedSeconds != 2.0 {
		t.Fatalf("aggregate = %+v", agg)
	}
}
