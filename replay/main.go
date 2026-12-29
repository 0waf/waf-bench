// Command waf-blazehttp-replay replays the external BlazeHTTP raw HTTP corpus
// through a real TCP/HTTP listener, classifies WAF blocks (HTTP 403) against
// corpus labels, and reports accuracy, latency, and throughput metrics.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"syscall"
	"time"
)

const (
	reportSchemaVersion      = 1
	defaultConcurrency       = 64
	defaultRuns              = 1
	defaultWarmupRuns        = 0
	defaultTimeout           = 30 * time.Second
	defaultKeepaliveDuration = 10 * time.Second
	defaultKeepaliveSamples  = 16
	maxConcurrency           = 65536
	maxKeepaliveSampleCount  = 1024
)

var errInterrupted = errors.New("interrupted")

type options struct {
	corpus           string
	target           string
	concurrency      int
	runs             int
	warmup           int
	timeout          time.Duration
	limit            int
	out              string
	keepalive        bool
	duration         time.Duration
	keepaliveSamples int
}

type TransportInfo struct {
	Framing              string `json:"framing"`
	ConnectionHeader     string `json:"connection_header"`
	RequestBytesChanged  string `json:"request_bytes_changed"`
	WriteHalfClosePolicy string `json:"write_half_close_policy"`
	LatencyIncludes      string `json:"latency_includes"`
}

type CorpusInfo struct {
	Root                string               `json:"root"`
	Format              string               `json:"format,omitempty"`
	Total               int                  `json:"total"`
	Black               int                  `json:"black"`
	White               int                  `json:"white"`
	Selected            int                  `json:"selected"`
	SelectedBlack       int                  `json:"selected_black"`
	SelectedWhite       int                  `json:"selected_white"`
	Selection           string               `json:"selection"`
	EffectiveExclusions *EffectiveExclusions `json:"effective_exclusions,omitempty"`
}

type FreshReport struct {
	SchemaVersion  int           `json:"schema_version"`
	Kind           string        `json:"kind"`
	Mode           string        `json:"mode"`
	GeneratedAtUTC string        `json:"generated_at_utc"`
	Target         string        `json:"target"`
	CorpusDir      string        `json:"corpus_dir"`
	Concurrency    int           `json:"concurrency"`
	TimeoutSeconds float64       `json:"timeout_seconds"`
	WarmupRuns     int           `json:"warmup_runs"`
	MeasuredRuns   int           `json:"measured_runs"`
	Limit          *int          `json:"limit"`
	Transport      TransportInfo `json:"transport"`
	Corpus         CorpusInfo    `json:"corpus"`
	Warmup         []RunSummary  `json:"warmup"`
	Runs           []RunSummary  `json:"runs"`
	Aggregate      Aggregate     `json:"aggregate"`
	Notes          []string      `json:"notes"`
}

type KeepaliveSampleInfo struct {
	ID           string `json:"id"`
	Label        string `json:"label"`
	RequestBytes int    `json:"request_bytes"`
}

type KeepaliveTransport struct {
	Framing             string `json:"framing"`
	RequestBytesChanged string `json:"request_bytes_changed"`
	LatencyIncludes     string `json:"latency_includes"`
}

type KeepaliveReport struct {
	SchemaVersion   int                   `json:"schema_version"`
	Kind            string                `json:"kind"`
	Mode            string                `json:"mode"`
	GeneratedAtUTC  string                `json:"generated_at_utc"`
	Target          string                `json:"target"`
	CorpusDir       string                `json:"corpus_dir"`
	Concurrency     int                   `json:"concurrency"`
	TimeoutSeconds  float64               `json:"timeout_seconds"`
	DurationSeconds float64               `json:"duration_seconds"`
	WarmupRuns      int                   `json:"warmup_runs"`
	MeasuredRuns    int                   `json:"measured_runs"`
	Corpus          CorpusInfo            `json:"corpus"`
	SelectionMethod string                `json:"selection_method"`
	SelectedSamples []KeepaliveSampleInfo `json:"selected_samples"`
	Transport       KeepaliveTransport    `json:"transport"`
	Warmup          []KeepaliveRunSummary `json:"warmup"`
	Runs            []KeepaliveRunSummary `json:"runs"`
	Aggregate       Aggregate             `json:"aggregate"`
	Notes           []string              `json:"notes"`
}

func usageText() string {
	return `usage: waf-blazehttp-replay --corpus DIR|PACK --target HOST:PORT [options]

Replays raw .black/.white HTTP request samples or a waf-bench .wbcorpus pack
over loopback TCP and reports detection/FP/accuracy metrics, latency
percentiles, and RPS.

Keep-alive full-corpus mode (default):
  Reuses persistent loopback TCP connections per worker. Only the Connection
  header is normalized to "keep-alive" (replacing existing Connection values);
  the request line, target, other headers, and body are sent byte-for-byte.
  Samples with incomplete or invalid framing, or responses that require the
  connection to close, reconnect before the next request. HTTP 403 is a WAF
  block; other valid HTTP statuses are non-blocks. Timeouts, resets, and
  malformed responses are recorded as errors.

Sustained keep-alive subset mode (--keepalive):
  Sends a deterministic balanced subset of clean bodyless HTTP/1.1 GET corpus
  samples repeatedly over persistent connections for --duration. This is a
  separate sustained-RPS scenario, not the full-corpus replay.

Options:
`
}

func parseOptions(args []string, stderr io.Writer) (options, error) {
	var opts options
	fs := flag.NewFlagSet("waf-blazehttp-replay", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		_, _ = io.WriteString(stderr, usageText())
		fs.PrintDefaults()
	}
	fs.StringVar(&opts.corpus, "corpus", "", "corpus directory containing .black/.white samples or a .wbcorpus pack (required)")
	fs.StringVar(&opts.target, "target", "", "target TCP host:port (required)")
	fs.IntVar(&opts.concurrency, "concurrency", defaultConcurrency, "concurrent client workers")
	fs.IntVar(&opts.runs, "runs", defaultRuns, "number of measured runs")
	fs.IntVar(&opts.warmup, "warmup", defaultWarmupRuns, "number of warmup runs before measured runs")
	fs.DurationVar(&opts.timeout, "timeout", defaultTimeout, "per-request timeout")
	fs.IntVar(&opts.limit, "limit", 0, "optional proportional black/white sample limit (0 = all)")
	fs.StringVar(&opts.out, "out", "", "optional path to also write the JSON summary")
	fs.BoolVar(&opts.keepalive, "keepalive", false, "run the sustained GET-subset RPS scenario instead of full-corpus replay")
	fs.DurationVar(&opts.duration, "duration", defaultKeepaliveDuration, "measured duration per keep-alive run")
	fs.IntVar(&opts.keepaliveSamples, "keepalive-samples", defaultKeepaliveSamples, "number of deterministic clean GET samples for keep-alive replay")
	if err := fs.Parse(args); err != nil {
		return options{}, err
	}
	if fs.NArg() != 0 {
		return options{}, fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	setFlags := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		setFlags[f.Name] = true
	})

	if opts.corpus == "" {
		return options{}, errors.New("--corpus is required")
	}
	if opts.target == "" {
		return options{}, errors.New("--target is required")
	}
	host, portText, err := net.SplitHostPort(opts.target)
	if err != nil || host == "" {
		return options{}, fmt.Errorf("--target must be host:port, got %q", opts.target)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return options{}, fmt.Errorf("--target has invalid port: %q", opts.target)
	}
	if opts.concurrency < 1 || opts.concurrency > maxConcurrency {
		return options{}, fmt.Errorf("--concurrency must be between 1 and %d", maxConcurrency)
	}
	if opts.runs < 1 {
		return options{}, errors.New("--runs must be positive")
	}
	if opts.warmup < 0 {
		return options{}, errors.New("--warmup must be non-negative")
	}
	if opts.timeout <= 0 {
		return options{}, errors.New("--timeout must be positive")
	}
	if opts.limit < 0 {
		return options{}, errors.New("--limit must be non-negative (0 means all)")
	}
	if opts.keepalive {
		if opts.duration <= 0 {
			return options{}, errors.New("--duration must be positive in keep-alive mode")
		}
		if opts.keepaliveSamples < 1 || opts.keepaliveSamples > maxKeepaliveSampleCount {
			return options{}, fmt.Errorf("--keepalive-samples must be between 1 and %d", maxKeepaliveSampleCount)
		}
	} else {
		if setFlags["duration"] {
			return options{}, errors.New("--duration is only valid with --keepalive")
		}
		if setFlags["keepalive-samples"] {
			return options{}, errors.New("--keepalive-samples is only valid with --keepalive")
		}
	}
	return opts, nil
}

func run(args []string, stdout, stderr io.Writer) error {
	opts, err := parseOptions(args, stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := runWithContext(ctx, opts, stdout); err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			if ctx.Err() != nil {
				return errInterrupted
			}
		}
		return err
	}
	return nil
}

func runWithContext(ctx context.Context, opts options, stdout io.Writer) error {
	samples, err := discoverSamples(opts.corpus)
	if err != nil {
		return err
	}
	corpusRoot := opts.corpus
	if abs, err := filepath.Abs(opts.corpus); err == nil {
		corpusRoot = abs
	}
	selected := samples
	selection := "all"
	if opts.limit > 0 && opts.limit < len(samples) {
		selected = selectProportional(samples, opts.limit)
		selection = "proportional_by_label"
	}
	black, white := countLabels(samples)
	selectedBlack, selectedWhite := countLabels(selected)
	corpusFormat := "raw-files"
	if len(samples) > 0 && samples[0].PackPath != "" {
		corpusFormat = corpusPackFormat
	}
	corpusInfo := CorpusInfo{
		Root:          corpusRoot,
		Format:        corpusFormat,
		Total:         len(samples),
		Black:         black,
		White:         white,
		Selected:      len(selected),
		SelectedBlack: selectedBlack,
		SelectedWhite: selectedWhite,
		Selection:     selection,
	}

	var report any
	if opts.keepalive {
		report, err = runKeepalive(ctx, opts, selected, corpusInfo)
	} else {
		report, err = runFullCorpus(ctx, opts, selected, corpusInfo)
	}
	if err != nil {
		return err
	}

	data, err := encodeJSON(report)
	if err != nil {
		return err
	}
	if opts.out != "" {
		if err := writeFileAtomic(opts.out, data); err != nil {
			return fmt.Errorf("write --out %s: %w", opts.out, err)
		}
	}
	if _, err := stdout.Write(data); err != nil {
		return fmt.Errorf("write summary to stdout: %w", err)
	}
	return nil
}

func runFullCorpus(
	ctx context.Context,
	opts options,
	selected []Sample,
	corpusInfo CorpusInfo,
) (FreshReport, error) {
	replayOpts := ReplayOptions{
		Target:      opts.target,
		Concurrency: opts.concurrency,
		Timeout:     opts.timeout,
	}
	runNumber := 0
	warmups := make([]RunSummary, 0, opts.warmup)
	measured := make([]RunSummary, 0, opts.runs)

	for i := 0; i < opts.warmup; i++ {
		runNumber++
		outcomes, elapsed, connectionsOpened, err := executeFullCorpusRun(ctx, selected, replayOpts)
		if err != nil {
			return FreshReport{}, err
		}
		summary := summarizeFreshRun(outcomes, elapsed.Seconds(), runNumber, true)
		summary.ConnectionsOpened = connectionsOpened
		warmups = append(warmups, summary)
	}
	for i := 0; i < opts.runs; i++ {
		runNumber++
		outcomes, elapsed, connectionsOpened, err := executeFullCorpusRun(ctx, selected, replayOpts)
		if err != nil {
			return FreshReport{}, err
		}
		summary := summarizeFreshRun(outcomes, elapsed.Seconds(), runNumber, false)
		summary.ConnectionsOpened = connectionsOpened
		measured = append(measured, summary)
	}
	if len(measured) > 0 && measured[0].EffectiveExclusions != nil {
		corpusInfo.EffectiveExclusions = measured[0].EffectiveExclusions
	}

	var limitPtr *int
	if opts.limit > 0 {
		limit := opts.limit
		limitPtr = &limit
	}
	report := FreshReport{
		SchemaVersion:  reportSchemaVersion,
		Kind:           "blazehttp-replay",
		Mode:           "keepalive_full_corpus",
		GeneratedAtUTC: time.Now().UTC().Format(time.RFC3339),
		Target:         opts.target,
		CorpusDir:      corpusInfo.Root,
		Concurrency:    opts.concurrency,
		TimeoutSeconds: opts.timeout.Seconds(),
		WarmupRuns:     len(warmups),
		MeasuredRuns:   len(measured),
		Limit:          limitPtr,
		Transport: TransportInfo{
			Framing:              "persistent loopback TCP connections reused per worker when request and response framing permit",
			ConnectionHeader:     "normalized to Connection: keep-alive (added when absent, replacing existing Connection values, duplicate Connection lines removed)",
			RequestBytesChanged:  "only the Connection header; request line, target, all other header bytes, and request body are sent unchanged",
			WriteHalfClosePolicy: "client write side is half-closed only when the raw sample has no header terminator or an incomplete Content-Length/chunked body; complete requests keep the write side open until the response is read",
			LatencyIncludes:      "TCP dial when a connection is opened or reconnected, request write, response headers, and response body drain (valid responses only)",
		},
		Corpus:    corpusInfo,
		Warmup:    warmups,
		Runs:      measured,
		Aggregate: aggregateRuns(measured),
		Notes: []string{
			"Descriptive baseline only; no SLO pass/fail gate is implied.",
			"HTTP 403 is classified as a WAF block; other valid HTTP statuses are non-blocks.",
			"Full-corpus replay normalizes only the Connection header to keep-alive and reuses persistent per-worker connections; samples with incomplete or invalid framing, or responses that require close, reconnect.",
			"Primary (conservative) metrics treat timeouts, resets, and protocol errors as non-block; valid_response_only excludes unresolved requests from denominators.",
			"Full scope is primary and includes every selected sample. Effective scope excludes documented black samples that a reverse proxy cannot decide from the raw corpus view (missing_body_framing or url_fragment); exclusions are listed and never silently dropped from full scope.",
			"RPS is completed valid HTTP responses divided by elapsed wall time, not a theoretical concurrency value.",
			"Client, NGINX, and upstream share the same host; results are machine-specific.",
		},
	}
	return report, nil
}

func runKeepalive(
	ctx context.Context,
	opts options,
	selected []Sample,
	corpusInfo CorpusInfo,
) (KeepaliveReport, error) {
	keepaliveSamples, err := selectKeepaliveSamples(selected, opts.keepaliveSamples)
	if err != nil {
		return KeepaliveReport{}, err
	}
	sampleInfos := make([]KeepaliveSampleInfo, 0, len(keepaliveSamples))
	keepaliveBlack, keepaliveWhite := 0, 0
	for _, item := range keepaliveSamples {
		sampleInfos = append(sampleInfos, KeepaliveSampleInfo{
			ID:           item.Sample.ID,
			Label:        item.Sample.Label,
			RequestBytes: len(item.Wire),
		})
		if item.Sample.Label == labelBlack {
			keepaliveBlack++
		} else {
			keepaliveWhite++
		}
	}
	corpusInfo.Selected = len(keepaliveSamples)
	corpusInfo.SelectedBlack = keepaliveBlack
	corpusInfo.SelectedWhite = keepaliveWhite
	corpusInfo.Selection = "deterministic_clean_get_subset"
	corpusInfo.EffectiveExclusions = nil

	replayOpts := ReplayOptions{
		Target:      opts.target,
		Concurrency: opts.concurrency,
		Timeout:     opts.timeout,
	}
	runNumber := 0
	warmups := make([]KeepaliveRunSummary, 0, opts.warmup)
	measured := make([]KeepaliveRunSummary, 0, opts.runs)
	for i := 0; i < opts.warmup; i++ {
		runNumber++
		summary, err := executeKeepaliveRun(ctx, keepaliveSamples, replayOpts, opts.duration)
		if err != nil {
			return KeepaliveReport{}, err
		}
		summary.Run = runNumber
		summary.Warmup = true
		warmups = append(warmups, summary)
	}
	for i := 0; i < opts.runs; i++ {
		runNumber++
		summary, err := executeKeepaliveRun(ctx, keepaliveSamples, replayOpts, opts.duration)
		if err != nil {
			return KeepaliveReport{}, err
		}
		summary.Run = runNumber
		summary.Warmup = false
		measured = append(measured, summary)
	}

	report := KeepaliveReport{
		SchemaVersion:   reportSchemaVersion,
		Kind:            "blazehttp-replay",
		Mode:            "keepalive",
		GeneratedAtUTC:  time.Now().UTC().Format(time.RFC3339),
		Target:          opts.target,
		CorpusDir:       corpusInfo.Root,
		Concurrency:     opts.concurrency,
		TimeoutSeconds:  opts.timeout.Seconds(),
		DurationSeconds: opts.duration.Seconds(),
		WarmupRuns:      len(warmups),
		MeasuredRuns:    len(measured),
		Corpus:          corpusInfo,
		SelectionMethod: fmt.Sprintf("deterministic selection of up to %d clean bodyless HTTP/1.1 GET samples, balanced between black and white when both labels have eligible samples (evenly strided within each label, sorted by id)", opts.keepaliveSamples),
		SelectedSamples: sampleInfos,
		Transport: KeepaliveTransport{
			Framing:             "persistent loopback HTTP/1.1 connections reused across requests until server close or error",
			RequestBytesChanged: "none; selected raw corpus GET samples are replayed byte-for-byte",
			LatencyIncludes:     "request write, response headers, and response body drain (TCP dial excluded except on reconnect)",
		},
		Warmup:    warmups,
		Runs:      measured,
		Aggregate: aggregateKeepaliveRuns(measured),
		Notes: []string{
			"Descriptive baseline only; no SLO pass/fail gate is implied.",
			"Sustained keep-alive subset RPS is reported separately from full-corpus keep-alive RPS and is not directly comparable.",
			"The sustained scenario uses a deterministic balanced subset of clean bodyless HTTP/1.1 GET corpus samples; the full-corpus replay remains the primary accuracy and throughput measurement.",
			"RPS is completed valid HTTP responses divided by elapsed wall time, including in-flight drain.",
			"Client, NGINX, and upstream share the same host; results are machine-specific.",
		},
	}
	return report, nil
}

func aggregateKeepaliveRuns(runs []KeepaliveRunSummary) Aggregate {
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

func encodeJSON(value any) ([]byte, error) {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(value); err != nil {
		return nil, fmt.Errorf("encode summary JSON: %w", err)
	}
	return buffer.Bytes(), nil
}

func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	temp, err := os.CreateTemp(dir, ".blazehttp-summary-*.tmp")
	if err != nil {
		return err
	}
	tempName := temp.Name()
	defer func() {
		_ = os.Remove(tempName)
	}()
	if _, err := temp.Write(data); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Chmod(0o644); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	return os.Rename(tempName, path)
}

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		if errors.Is(err, errInterrupted) {
			os.Exit(130)
		}
		fmt.Fprintf(os.Stderr, "waf-blazehttp-replay: %v\n", err)
		os.Exit(2)
	}
}
