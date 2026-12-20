package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCLIFreshModeAndOutFile(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	samples := map[string]string{
		"black/block.black":    "GET /block HTTP/1.1\r\nHost: x\r\n\r\n",
		"black/allow.black":    "GET /black-allow HTTP/1.1\r\nHost: x\r\n\r\n",
		"white/00-block.white": "GET /block-white HTTP/1.1\r\nHost: x\r\n\r\n",
	}
	for i := 0; i < 7; i++ {
		samples[fmt.Sprintf("white/%02d-ok.white", i+1)] =
			fmt.Sprintf("GET /ok%d HTTP/1.1\r\nHost: x\r\n\r\n", i)
	}
	for id, raw := range samples {
		writeTestFile(t, filepath.Join(root, filepath.FromSlash(id)), []byte(raw))
	}

	server := startTestTCPServer(t, func(conn net.Conn) {
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		raw, err := readFramedRequest(conn)
		if err != nil {
			return
		}
		status := 200
		if bytes.Contains(raw, []byte("/block")) {
			status = 403
		}
		writeFixedResponse(conn, status, "upstream-ok\n", "close")
	})

	outPath := filepath.Join(t.TempDir(), "nested", "summary.json")
	var stdout, stderr bytes.Buffer
	err := run([]string{
		"--corpus", root,
		"--target", server.addr(),
		"--concurrency", "4",
		"--runs", "2",
		"--warmup", "1",
		"--limit", "5",
		"--timeout", "2s",
		"--out", outPath,
	}, &stdout, &stderr)
	if err != nil {
		t.Fatalf("run: %v (stderr=%s)", err, stderr.String())
	}
	fileData, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read --out: %v", err)
	}
	if !bytes.Equal(fileData, stdout.Bytes()) {
		t.Fatalf("--out file and stdout differ")
	}
	var report FreshReport
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("decode report: %v", err)
	}
	if report.SchemaVersion != 1 || report.Kind != "blazehttp-replay" || report.Mode != "keepalive_full_corpus" {
		t.Fatalf("report metadata = %+v", report)
	}
	if report.Corpus.Total != 10 || report.Corpus.Black != 2 || report.Corpus.White != 8 {
		t.Fatalf("corpus counts = %+v", report.Corpus)
	}
	if report.Limit == nil || *report.Limit != 5 {
		t.Fatalf("limit = %v, want 5", report.Limit)
	}
	if report.Corpus.Selected != 5 || report.Corpus.SelectedBlack != 1 || report.Corpus.SelectedWhite != 4 {
		t.Fatalf("selected corpus = %+v, want 5 total / 1 black / 4 white", report.Corpus)
	}
	if report.Corpus.Selection != "proportional_by_label" {
		t.Fatalf("selection = %q", report.Corpus.Selection)
	}
	if report.WarmupRuns != 1 || report.MeasuredRuns != 2 ||
		len(report.Warmup) != 1 || len(report.Runs) != 2 {
		t.Fatalf("run counts = warmup:%d measured:%d report len %d/%d",
			report.WarmupRuns, report.MeasuredRuns, len(report.Warmup), len(report.Runs))
	}
	for i, result := range report.Runs {
		if result.Attempted != 5 || result.Completed != 5 || result.Errors != 0 {
			t.Fatalf("run %d counts = %+v", i, result)
		}
		if result.RequestsPerSec <= 0 || result.ElapsedSeconds <= 0 {
			t.Fatalf("run %d rps/elapsed = %+v", i, result)
		}
		if result.Metrics.Full.Conservative.Total != 5 ||
			result.Metrics.Effective.Conservative.Total != 5 {
			t.Fatalf("run %d metrics = %+v", i, result.Metrics)
		}
	}
	if report.Aggregate.MeasuredRuns != 2 || report.Aggregate.MedianRPS <= 0 {
		t.Fatalf("aggregate = %+v", report.Aggregate)
	}
	if report.Corpus.EffectiveExclusions == nil || report.Corpus.EffectiveExclusions.ExcludedBlack != 0 {
		t.Fatalf("corpus effective exclusions = %+v", report.Corpus.EffectiveExclusions)
	}
}

func TestCLIKeepaliveMode(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	samples := map[string]string{
		"black/1.black": "GET /b1 HTTP/1.1\r\nHost: x\r\n\r\n",
		"black/2.black": "GET /b2 HTTP/1.1\r\nHost: x\r\n\r\n",
		"white/1.white": "GET /w1 HTTP/1.1\r\nHost: x\r\n\r\n",
		"white/2.white": "GET /w2 HTTP/1.1\r\nHost: x\r\n\r\n",
		"skip.black":    "GET /skip HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
	}
	for id, raw := range samples {
		writeTestFile(t, filepath.Join(root, filepath.FromSlash(id)), []byte(raw))
	}

	server := startTestTCPServer(t, func(conn net.Conn) {
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		reader := bufio.NewReader(conn)
		for {
			var request bytes.Buffer
			for {
				line, err := reader.ReadString('\n')
				if err != nil {
					return
				}
				request.WriteString(line)
				if line == "\r\n" {
					break
				}
			}
			status := 200
			if bytes.Contains(request.Bytes(), []byte("/b")) {
				status = 403
			}
			writeFixedResponse(conn, status, "upstream-ok\n", "keep-alive")
		}
	})

	var stdout, stderr bytes.Buffer
	err := run([]string{
		"--corpus", root,
		"--target", server.addr(),
		"--keepalive",
		"--duration", "120ms",
		"--runs", "1",
		"--concurrency", "2",
		"--timeout", "2s",
		"--keepalive-samples", "4",
	}, &stdout, &stderr)
	if err != nil {
		t.Fatalf("run keepalive: %v (stderr=%s)", err, stderr.String())
	}
	var report KeepaliveReport
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("decode keepalive report: %v", err)
	}
	if report.Mode != "keepalive" || report.MeasuredRuns != 1 || len(report.Runs) != 1 {
		t.Fatalf("keepalive report metadata = %+v", report)
	}
	if len(report.SelectedSamples) != 4 || report.Corpus.SelectedBlack != 2 || report.Corpus.SelectedWhite != 2 {
		t.Fatalf("keepalive selection = %+v / %+v", report.Corpus, report.SelectedSamples)
	}
	for _, selected := range report.SelectedSamples {
		if selected.ID == "skip.black" {
			t.Fatalf("ineligible sample selected: %+v", selected)
		}
	}
	runResult := report.Runs[0]
	if runResult.Completed == 0 || runResult.Errors != 0 || runResult.RequestsPerSec <= 0 {
		t.Fatalf("keepalive run = %+v", runResult)
	}
	if report.Aggregate.MedianRPS <= 0 {
		t.Fatalf("keepalive aggregate = %+v", report.Aggregate)
	}
}

func TestCLIHelpAndValidation(t *testing.T) {
	t.Parallel()
	var stdout, stderr bytes.Buffer
	if err := run([]string{"--help"}, &stdout, &stderr); err != nil {
		t.Fatalf("run --help: %v", err)
	}
	if !strings.Contains(stderr.String(), "usage: waf-blazehttp-replay") {
		t.Fatalf("help output = %q", stderr.String())
	}

	cases := [][]string{
		{},
		{"--corpus", t.TempDir()},
		{"--corpus", t.TempDir(), "--target", "http://127.0.0.1:80"},
		{"--corpus", t.TempDir(), "--target", "127.0.0.1"},
		{"--corpus", t.TempDir(), "--target", ":80"},
		{"--corpus", t.TempDir(), "--target", "127.0.0.1:0"},
		{"--corpus", t.TempDir(), "--target", "127.0.0.1:80", "--concurrency", "0"},
		{"--corpus", t.TempDir(), "--target", "127.0.0.1:80", "--runs", "0"},
		{"--corpus", t.TempDir(), "--target", "127.0.0.1:80", "--warmup", "-1"},
		{"--corpus", t.TempDir(), "--target", "127.0.0.1:80", "--timeout", "0s"},
		{"--corpus", t.TempDir(), "--target", "127.0.0.1:80", "--limit=-1"},
		{"--corpus", t.TempDir(), "--target", "127.0.0.1:80", "--duration", "1s"},
		{"--corpus", t.TempDir(), "--target", "127.0.0.1:80", "--keepalive", "--duration", "0s"},
		{"--corpus", t.TempDir(), "--target", "127.0.0.1:80", "--keepalive", "--keepalive-samples", "0"},
		{"--corpus", t.TempDir(), "--target", "127.0.0.1:80", "--unknown"},
	}
	for _, args := range cases {
		args := args
		var out, errOut bytes.Buffer
		if err := run(args, &out, &errOut); err == nil {
			t.Errorf("run(%v) succeeded, want error", args)
		}
	}

	missingCorpus := filepath.Join(t.TempDir(), "missing")
	var out, errOut bytes.Buffer
	err := run([]string{
		"--corpus", missingCorpus,
		"--target", "127.0.0.1:9",
	}, &out, &errOut)
	if err == nil {
		t.Fatal("run with missing corpus succeeded, want error")
	}
}

func TestAggregateKeepaliveRuns(t *testing.T) {
	t.Parallel()
	if got := aggregateKeepaliveRuns(nil); got != (Aggregate{}) {
		t.Fatalf("empty keepalive aggregate = %+v", got)
	}
	runs := []KeepaliveRunSummary{
		{RequestsPerSec: 100, ElapsedSeconds: 1.0},
		{RequestsPerSec: 300, ElapsedSeconds: 1.2},
		{RequestsPerSec: 200, ElapsedSeconds: 1.1},
	}
	agg := aggregateKeepaliveRuns(runs)
	if agg.MeasuredRuns != 3 || agg.MedianRPS != 200 ||
		agg.MinRPS != 100 || agg.MaxRPS != 300 || agg.MeanRPS != 200 ||
		agg.MedianElapsedSeconds != 1.1 {
		t.Fatalf("keepalive aggregate = %+v", agg)
	}
}
