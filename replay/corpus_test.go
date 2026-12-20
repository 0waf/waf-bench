package main

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func writeTestFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func TestDiscoverSamplesAndLabels(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "b", "1.black"), []byte("GET / HTTP/1.1\r\n\r\n"))
	writeTestFile(t, filepath.Join(root, "a", "2.white"), []byte("GET / HTTP/1.1\r\n\r\n"))
	writeTestFile(t, filepath.Join(root, "a", "ignore.txt"), []byte("ignored"))
	writeTestFile(t, filepath.Join(root, "embed.go"), []byte("package corpus"))

	samples, err := discoverSamples(root)
	if err != nil {
		t.Fatalf("discoverSamples: %v", err)
	}
	if len(samples) != 2 {
		t.Fatalf("len(samples) = %d, want 2", len(samples))
	}
	if samples[0].ID != "a/2.white" || samples[0].Label != labelWhite {
		t.Fatalf("samples[0] = %+v, want a/2.white white", samples[0])
	}
	if samples[1].ID != "b/1.black" || samples[1].Label != labelBlack {
		t.Fatalf("samples[1] = %+v, want b/1.black black", samples[1])
	}
	black, white := countLabels(samples)
	if black != 1 || white != 1 {
		t.Fatalf("label counts = black:%d white:%d, want 1/1", black, white)
	}
}

func TestDiscoverSamplesErrors(t *testing.T) {
	t.Parallel()
	if _, err := discoverSamples(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("discoverSamples(missing) succeeded, want error")
	}
	empty := t.TempDir()
	if _, err := discoverSamples(empty); err == nil {
		t.Fatal("discoverSamples(empty) succeeded, want error")
	}
	fileRoot := filepath.Join(empty, "not-a-dir")
	writeTestFile(t, fileRoot, []byte("x"))
	if _, err := discoverSamples(fileRoot); err == nil {
		t.Fatal("discoverSamples(file) succeeded, want error")
	}
}

func makeLabeledSamples(black, white int) []Sample {
	samples := make([]Sample, 0, black+white)
	for i := 0; i < black; i++ {
		samples = append(samples, Sample{
			ID:    "black-" + string(rune('a'+i%26)) + "-" + string(rune('0'+i/26)),
			Label: labelBlack,
		})
	}
	for i := 0; i < white; i++ {
		samples = append(samples, Sample{
			ID:    "white-" + string(rune('a'+i%26)) + "-" + string(rune('0'+i/26)),
			Label: labelWhite,
		})
	}
	// Sort by ID to mirror discoverSamples.
	for i := 0; i < len(samples); i++ {
		for j := i + 1; j < len(samples); j++ {
			if samples[j].ID < samples[i].ID {
				samples[i], samples[j] = samples[j], samples[i]
			}
		}
	}
	return samples
}

func TestSelectProportional(t *testing.T) {
	t.Parallel()
	samples := makeLabeledSamples(10, 90)
	if got := len(selectProportional(samples, 0)); got != len(samples) {
		t.Fatalf("limit 0 selected %d, want %d", got, len(samples))
	}
	if got := len(selectProportional(samples, len(samples)+5)); got != len(samples) {
		t.Fatalf("large limit selected %d, want %d", got, len(samples))
	}

	selected := selectProportional(samples, 10)
	black, white := countLabels(selected)
	if black != 1 || white != 9 || len(selected) != 10 {
		t.Fatalf("limit 10 selected black=%d white=%d total=%d, want 1/9/10", black, white, len(selected))
	}
	// IDs must be restored to sorted order.
	for i := 1; i < len(selected); i++ {
		if selected[i-1].ID >= selected[i].ID {
			t.Fatalf("selected IDs not sorted: %q >= %q", selected[i-1].ID, selected[i].ID)
		}
	}

	selected = selectProportional(samples, 5)
	black, white = countLabels(selected)
	if black != 1 || white != 4 {
		t.Fatalf("limit 5 selected black=%d white=%d, want 1/4", black, white)
	}

	selected = selectProportional(samples, 1)
	black, white = countLabels(selected)
	if len(selected) != 1 || black != 0 || white != 1 {
		t.Fatalf("limit 1 selected black=%d white=%d, want 0/1", black, white)
	}
}

func TestEvenlyIndices(t *testing.T) {
	t.Parallel()
	if got := evenlyIndices(10, 0); got != nil {
		t.Fatalf("evenlyIndices(10,0) = %v, want nil", got)
	}
	if got := evenlyIndices(3, 5); !reflect.DeepEqual(got, []int{0, 1, 2}) {
		t.Fatalf("evenlyIndices(3,5) = %v, want [0 1 2]", got)
	}
	if got := evenlyIndices(90, 9); !reflect.DeepEqual(got, []int{0, 10, 20, 30, 40, 50, 60, 70, 80}) {
		t.Fatalf("evenlyIndices(90,9) = %v", got)
	}
}

func TestEffectiveExclusion(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		raw  string
		want string
	}{
		{
			name: "post missing framing",
			raw:  "POST /x HTTP/1.1\r\nHost: example.com\r\n\r\npayload",
			want: exclusionMissingBodyFraming,
		},
		{
			name: "lowercase put missing framing",
			raw:  "put /x HTTP/1.1\r\nHost: example.com\r\n\r\npayload",
			want: exclusionMissingBodyFraming,
		},
		{
			name: "post has content length",
			raw:  "POST /x HTTP/1.1\r\nHost: example.com\r\nContent-Length: 7\r\n\r\npayload",
			want: "",
		},
		{
			name: "post has transfer encoding",
			raw:  "POST /x HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
			want: "",
		},
		{
			name: "get without framing",
			raw:  "GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n",
			want: "",
		},
		{
			name: "url fragment",
			raw:  "GET /x#frag HTTP/1.1\r\nHost: example.com\r\n\r\n",
			want: exclusionURLFragment,
		},
		{
			name: "url fragment takes precedence",
			raw:  "POST /x#frag HTTP/1.1\r\nHost: example.com\r\n\r\n",
			want: exclusionURLFragment,
		},
		{
			name: "unencoded space in target",
			raw:  "POST /a b HTTP/1.1\r\nHost: example.com\r\n\r\npayload",
			want: exclusionMissingBodyFraming,
		},
		{
			name: "malformed request line fallback",
			raw:  "POST /x",
			want: exclusionMissingBodyFraming,
		},
		{
			name: "header names are case insensitive",
			raw:  "POST /x HTTP/1.1\r\ncontent-length: 0\r\n\r\n",
			want: "",
		},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := effectiveExclusion([]byte(tc.raw)); got != tc.want {
				t.Fatalf("effectiveExclusion(%q) = %q, want %q", tc.raw, got, tc.want)
			}
		})
	}
}

func TestNormalizeConnectionKeepAlive(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		raw  string
		want string
	}{
		{
			name: "adds connection header",
			raw:  "POST /path?q=1 HTTP/1.1\r\nHost: example.com\r\nX-Test: a\r\nContent-Length: 4\r\n\r\nbody",
			want: "POST /path?q=1 HTTP/1.1\r\nHost: example.com\r\nX-Test: a\r\nContent-Length: 4\r\nConnection: keep-alive\r\n\r\nbody",
		},
		{
			name: "replaces existing close",
			raw:  "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\nX: y\r\n\r\n",
			want: "GET / HTTP/1.1\r\nHost: x\r\nConnection: keep-alive\r\nX: y\r\n\r\n",
		},
		{
			name: "keeps existing keep alive",
			raw:  "GET / HTTP/1.1\r\nHost: x\r\nConnection: keep-alive\r\n\r\n",
			want: "GET / HTTP/1.1\r\nHost: x\r\nConnection: keep-alive\r\n\r\n",
		},
		{
			name: "replaces upgrade only in connection header",
			raw:  "GET /ws HTTP/1.1\r\nHost: x\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n",
			want: "GET /ws HTTP/1.1\r\nHost: x\r\nConnection: keep-alive\r\nUpgrade: websocket\r\n\r\n",
		},
		{
			name: "preserves lf line endings",
			raw:  "GET / HTTP/1.1\nHost: x\n\n",
			want: "GET / HTTP/1.1\nHost: x\nConnection: keep-alive\n\n",
		},
		{
			name: "deduplicates connection headers",
			raw:  "GET / HTTP/1.1\r\nConnection: close\r\nHost: x\r\nConnection: upgrade\r\n\r\n",
			want: "GET / HTTP/1.1\r\nConnection: keep-alive\r\nHost: x\r\n\r\n",
		},
		{
			name: "preserves malformed header lines",
			raw:  "GET / HTTP/1.1\r\nBadHeader\r\nHost: x\r\n\r\n",
			want: "GET / HTTP/1.1\r\nBadHeader\r\nHost: x\r\nConnection: keep-alive\r\n\r\n",
		},
		{
			name: "no terminator unchanged",
			raw:  "GET / HTTP/1.1\r\nHost: x",
			want: "GET / HTTP/1.1\r\nHost: x",
		},
		{
			name: "no headers inserts header",
			raw:  "GET / HTTP/1.1\r\n\r\n",
			want: "GET / HTTP/1.1\r\nConnection: keep-alive\r\n\r\n",
		},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := normalizeConnectionKeepAlive([]byte(tc.raw))
			if string(got) != tc.want {
				t.Fatalf("normalizeConnectionKeepAlive(%q)\n got: %q\nwant: %q", tc.raw, got, tc.want)
			}
		})
	}
}

func TestRequestCanReuseConnection(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		raw  string
		want bool
	}{
		{
			name: "complete get",
			raw:  "GET / HTTP/1.1\r\nHost: x\r\n\r\n",
			want: true,
		},
		{
			name: "complete post content length",
			raw:  "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello",
			want: true,
		},
		{
			name: "complete chunked post",
			raw:  "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
			want: true,
		},
		{
			name: "short content length body",
			raw:  "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhell",
			want: false,
		},
		{
			name: "extra bytes beyond content length",
			raw:  "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello!",
			want: false,
		},
		{
			name: "body without framing",
			raw:  "POST / HTTP/1.1\r\nHost: x\r\n\r\nbody",
			want: false,
		},
		{
			name: "duplicate connection ids",
			raw:  "GET / HTTP/1.1\r\nHost: x\r\nHost: y\r\n\r\n",
			want: false,
		},
		{
			name: "http10",
			raw:  "GET / HTTP/1.0\r\nHost: x\r\n\r\n",
			want: false,
		},
		{
			name: "malformed header",
			raw:  "GET / HTTP/1.1\r\nBadHeader\r\nHost: x\r\n\r\n",
			want: false,
		},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			raw := []byte(tc.raw)
			if got := requestCanReuseConnection(raw, parseRequestMeta(raw)); got != tc.want {
				t.Fatalf("requestCanReuseConnection(%q) = %v, want %v", tc.raw, got, tc.want)
			}
		})
	}
}

func TestRequestNeedsWriteHalfClose(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		raw  string
		want bool
	}{
		{
			name: "complete get",
			raw:  "GET / HTTP/1.1\r\nHost: x\r\n\r\n",
			want: false,
		},
		{
			name: "post without framing does not wait",
			raw:  "POST / HTTP/1.1\r\nHost: x\r\n\r\nbody",
			want: false,
		},
		{
			name: "complete content length",
			raw:  "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello",
			want: false,
		},
		{
			name: "extra bytes beyond content length",
			raw:  "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello!",
			want: false,
		},
		{
			name: "short content length body",
			raw:  "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhell",
			want: true,
		},
		{
			name: "zero content length",
			raw:  "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n",
			want: false,
		},
		{
			name: "invalid content length rejected from headers",
			raw:  "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: abc\r\n\r\n",
			want: false,
		},
		{
			name: "conflicting content lengths rejected from headers",
			raw:  "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello",
			want: false,
		},
		{
			name: "complete chunked body",
			raw:  "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
			want: false,
		},
		{
			name: "chunked body with trailer",
			raw:  "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-T: v\r\n\r\n",
			want: false,
		},
		{
			name: "incomplete chunked body",
			raw:  "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel",
			want: true,
		},
		{
			name: "chunked missing terminator",
			raw:  "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n",
			want: true,
		},
		{
			name: "no header terminator",
			raw:  "GET / HTTP/1.1\r\nHost: x",
			want: true,
		},
		{
			name: "invalid transfer encoding rejected from headers",
			raw:  "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: gzip\r\n\r\n",
			want: false,
		},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			raw := []byte(tc.raw)
			if got := requestNeedsWriteHalfClose(raw, parseRequestMeta(raw)); got != tc.want {
				t.Fatalf("requestNeedsWriteHalfClose(%q) = %v, want %v", tc.raw, got, tc.want)
			}
		})
	}
}

func TestCleanKeepaliveGET(t *testing.T) {
	t.Parallel()
	valid := "GET /path?q=1 HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test\r\n\r\n"
	if method, ok := cleanKeepaliveGET([]byte(valid)); !ok || method != "GET" {
		t.Fatalf("cleanKeepaliveGET(valid) = %q,%v, want GET,true", method, ok)
	}
	validWithKeepAlive := "GET / HTTP/1.1\r\nHost: x\r\nConnection: keep-alive\r\n\r\n"
	if _, ok := cleanKeepaliveGET([]byte(validWithKeepAlive)); !ok {
		t.Fatal("Connection: keep-alive GET should be eligible")
	}
	validWithZeroLength := "GET / HTTP/1.1\r\nHost: x\r\nConnection: keep-alive\r\nContent-Length: 0\r\n\r\n"
	if _, ok := cleanKeepaliveGET([]byte(validWithZeroLength)); !ok {
		t.Fatal("Content-Length: 0 GET should be eligible")
	}
	ineligible := map[string]string{
		"post":               "POST / HTTP/1.1\r\nHost: x\r\n\r\n",
		"connection close":   "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
		"connection upgrade": "GET / HTTP/1.1\r\nHost: x\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n",
		"content length":     "GET / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\n",
		"transfer encoding":  "GET / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n",
		"upgrade header":     "GET / HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n\r\n",
		"expect":             "GET / HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\n\r\n",
		"no host":            "GET / HTTP/1.1\r\nUser-Agent: x\r\n\r\n",
		"duplicate host":     "GET / HTTP/1.1\r\nHost: x\r\nHost: y\r\n\r\n",
		"relative target":    "GET foo HTTP/1.1\r\nHost: x\r\n\r\n",
		"fragment target":    "GET /x#frag HTTP/1.1\r\nHost: x\r\n\r\n",
		"space target":       "GET /x y HTTP/1.1\r\nHost: x\r\n\r\n",
		"trailing body":      "GET / HTTP/1.1\r\nHost: x\r\n\r\nbody",
		"lf only":            "GET / HTTP/1.1\nHost: x\n\n",
		"http10":             "GET / HTTP/1.0\r\nHost: x\r\n\r\n",
		"invalid header":     "GET / HTTP/1.1\r\nHost: x\r\nBadHeader\r\n\r\n",
		"folded header":      "GET / HTTP/1.1\r\nHost: x\r\nX-A: one\r\n two\r\n\r\n",
	}
	for name, raw := range ineligible {
		if _, ok := cleanKeepaliveGET([]byte(raw)); ok {
			t.Errorf("cleanKeepaliveGET(%s) accepted ineligible request", name)
		}
	}
}

func TestSelectKeepaliveSamples(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	var samples []Sample
	for i := 0; i < 6; i++ {
		blackPath := filepath.Join(root, "b", string(rune('a'+i))+".black")
		whitePath := filepath.Join(root, "w", string(rune('a'+i))+".white")
		writeTestFile(t, blackPath, []byte("GET /b"+string(rune('0'+i))+" HTTP/1.1\r\nHost: x\r\n\r\n"))
		writeTestFile(t, whitePath, []byte("GET /w"+string(rune('0'+i))+" HTTP/1.1\r\nHost: x\r\n\r\n"))
		samples = append(samples,
			Sample{ID: "b/" + string(rune('a'+i)) + ".black", Path: blackPath, Label: labelBlack},
			Sample{ID: "w/" + string(rune('a'+i)) + ".white", Path: whitePath, Label: labelWhite},
		)
	}
	ineligible := filepath.Join(root, "skip.black")
	writeTestFile(t, ineligible, []byte("GET /skip HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"))
	samples = append(samples, Sample{ID: "skip.black", Path: ineligible, Label: labelBlack})

	selected, err := selectKeepaliveSamples(samples, 6)
	if err != nil {
		t.Fatalf("selectKeepaliveSamples: %v", err)
	}
	if len(selected) != 6 {
		t.Fatalf("selected %d samples, want 6", len(selected))
	}
	black, white := 0, 0
	for _, item := range selected {
		if item.Sample.ID == "skip.black" {
			t.Fatalf("selected ineligible sample %s", item.Sample.ID)
		}
		if item.Sample.Label == labelBlack {
			black++
		} else {
			white++
		}
	}
	if black != 3 || white != 3 {
		t.Fatalf("selected black=%d white=%d, want 3/3", black, white)
	}

	if _, err := selectKeepaliveSamples([]Sample{
		{ID: "only.black", Path: filepath.Join(root, "only.black"), Label: labelBlack},
	}, 4); err == nil {
		t.Fatal("selectKeepaliveSamples with only ineligible sample succeeded, want error")
	}
}

func TestParseRequestMetaBadInputs(t *testing.T) {
	t.Parallel()
	for _, raw := range [][]byte{
		nil,
		[]byte(""),
		[]byte("GET / HTTP/1.1"),
		[]byte("\r\n\r\n"),
		bytes.Repeat([]byte("x"), 128),
	} {
		meta := parseRequestMeta(raw)
		_ = meta.Method
		_ = effectiveExclusion(raw)
		_ = normalizeConnectionKeepAlive(raw)
	}
}
