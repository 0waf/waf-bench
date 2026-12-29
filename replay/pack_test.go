package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type testPackRecord struct {
	ID    string
	Label string
	Raw   []byte
}

func writeTestPack(
	t *testing.T,
	path string,
	records []testPackRecord,
	headerMutate func(map[string]any),
	indexMutate func([]byte),
) {
	t.Helper()
	dataOffset := int64(12 + corpusPackHeaderSize)
	var data bytes.Buffer
	var ids bytes.Buffer
	var index bytes.Buffer
	black, white := 0, 0
	for _, record := range records {
		rawOffset := uint64(data.Len())
		idOffset := uint32(ids.Len())
		data.Write(record.Raw)
		ids.WriteString(record.ID)
		labelByte := byte(0)
		if record.Label == labelBlack {
			labelByte = 1
			black++
		} else {
			white++
		}
		var entry [corpusPackIndexEntrySize]byte
		binary.BigEndian.PutUint64(entry[0:8], rawOffset)
		binary.BigEndian.PutUint32(entry[8:12], uint32(len(record.Raw)))
		binary.BigEndian.PutUint32(entry[12:16], idOffset)
		binary.BigEndian.PutUint32(entry[16:20], uint32(len(record.ID)))
		entry[20] = labelByte
		index.Write(entry[:])
	}
	fileSize := dataOffset + int64(data.Len()+ids.Len()+index.Len())
	header := map[string]any{
		"format":           corpusPackFormat,
		"id":               "test",
		"name":             "Test Pack",
		"version":          "v1",
		"source":           "https://example.invalid/test",
		"revision":         "abc",
		"license":          "MIT",
		"projection":       "test-http-v1",
		"records":          len(records),
		"black":            black,
		"white":            white,
		"records_sha256":   strings.Repeat("0", 64),
		"hash_kind":        "test",
		"data_offset":      dataOffset,
		"data_bytes":       data.Len(),
		"ids_offset":       dataOffset + int64(data.Len()),
		"ids_bytes":        ids.Len(),
		"index_offset":     dataOffset + int64(data.Len()+ids.Len()),
		"index_entry_size": corpusPackIndexEntrySize,
		"file_size":        fileSize,
	}
	if headerMutate != nil {
		headerMutate(header)
	}
	encoded, err := json.Marshal(header)
	if err != nil {
		t.Fatalf("marshal header: %v", err)
	}
	if len(encoded) > corpusPackHeaderSize {
		t.Fatalf("test header too large: %d", len(encoded))
	}
	padded := make([]byte, corpusPackHeaderSize)
	copy(padded, encoded)
	for i := len(encoded); i < len(padded); i++ {
		padded[i] = ' '
	}
	indexBytes := index.Bytes()
	if indexMutate != nil {
		indexMutate(indexBytes)
	}
	var out bytes.Buffer
	out.WriteString(corpusPackMagic)
	if err := binary.Write(&out, binary.BigEndian, uint32(corpusPackHeaderSize)); err != nil {
		t.Fatalf("write header length: %v", err)
	}
	out.Write(padded)
	out.Write(data.Bytes())
	out.Write(ids.Bytes())
	out.Write(indexBytes)
	if err := os.WriteFile(path, out.Bytes(), 0o644); err != nil {
		t.Fatalf("write pack: %v", err)
	}
}

func TestDiscoverPackSamplesAndLoader(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	packPath := filepath.Join(root, "test.wbcorpus")
	records := []testPackRecord{
		{
			ID:    "black/1",
			Label: labelBlack,
			Raw:   []byte("GET /block HTTP/1.1\r\nHost: x\r\n\r\n"),
		},
		{
			ID:    "white/1",
			Label: labelWhite,
			Raw:   []byte("GET /allow HTTP/1.1\r\nHost: x\r\n\r\n"),
		},
	}
	writeTestPack(t, packPath, records, nil, nil)

	samples, err := discoverSamples(packPath)
	if err != nil {
		t.Fatalf("discoverSamples(pack): %v", err)
	}
	if len(samples) != 2 {
		t.Fatalf("len(samples) = %d, want 2", len(samples))
	}
	if samples[0].ID != "black/1" || samples[0].Label != labelBlack ||
		samples[1].ID != "white/1" || samples[1].Label != labelWhite {
		t.Fatalf("unexpected samples: %+v", samples)
	}
	for i := range samples {
		if samples[i].PackPath != packPath || samples[i].Offset <= 0 ||
			samples[i].Size != int64(len(records[i].Raw)) {
			t.Fatalf("sample %d pack metadata = %+v", i, samples[i])
		}
	}

	loader, err := newSampleLoader(samples)
	if err != nil {
		t.Fatalf("newSampleLoader: %v", err)
	}
	defer loader.close()
	for i, sample := range samples {
		raw, err := loader.read(sample)
		if err != nil {
			t.Fatalf("loader.read(%d): %v", i, err)
		}
		if !bytes.Equal(raw, records[i].Raw) {
			t.Fatalf("loader.read(%d) = %q, want %q", i, raw, records[i].Raw)
		}
	}

	keepalive, err := selectKeepaliveSamples(samples, 4)
	if err != nil {
		t.Fatalf("selectKeepaliveSamples: %v", err)
	}
	if len(keepalive) != 2 {
		t.Fatalf("len(keepalive) = %d, want 2", len(keepalive))
	}
}

func TestExecuteFullCorpusRunWithPack(t *testing.T) {
	t.Parallel()
	packPath := filepath.Join(t.TempDir(), "test.wbcorpus")
	records := []testPackRecord{
		{
			ID:    "black/1",
			Label: labelBlack,
			Raw:   []byte("GET /block HTTP/1.1\r\nHost: x\r\n\r\n"),
		},
		{
			ID:    "white/1",
			Label: labelWhite,
			Raw:   []byte("GET /allow HTTP/1.1\r\nHost: x\r\n\r\n"),
		},
	}
	writeTestPack(t, packPath, records, nil, nil)
	samples, err := discoverSamples(packPath)
	if err != nil {
		t.Fatalf("discoverSamples: %v", err)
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
		writeFixedResponse(conn, status, "ok", "close")
	})

	outcomes, _, _, err := executeFullCorpusRun(
		context.Background(),
		samples,
		ReplayOptions{
			Target:      server.addr(),
			Concurrency: 2,
			Timeout:     time.Second,
		},
	)
	if err != nil {
		t.Fatalf("executeFullCorpusRun: %v", err)
	}
	if len(outcomes) != 2 {
		t.Fatalf("len(outcomes) = %d, want 2", len(outcomes))
	}
	for _, outcome := range outcomes {
		if !outcome.Completed {
			t.Fatalf("outcome not completed: %+v", outcome)
		}
	}
	metrics := computeRunMetrics(outcomes).Full.Conservative
	if metrics.TP != 1 || metrics.TN != 1 || metrics.FN != 0 || metrics.FP != 0 {
		t.Fatalf("metrics = %+v, want TP=1 TN=1 FN=0 FP=0", metrics)
	}
}

func TestMalformedPackIsRejected(t *testing.T) {
	t.Parallel()
	records := []testPackRecord{
		{
			ID:    "black/1",
			Label: labelBlack,
			Raw:   []byte("GET /block HTTP/1.1\r\nHost: x\r\n\r\n"),
		},
	}
	t.Run("bad magic", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "bad.wbcorpus")
		writeTestPack(t, path, records, nil, nil)
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		copy(data[:8], []byte("BADMAGIC"))
		if err := os.WriteFile(path, data, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := discoverSamples(path); err == nil {
			t.Fatal("discoverSamples accepted bad magic")
		}
	})
	t.Run("bad format", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "bad.wbcorpus")
		writeTestPack(t, path, records, func(header map[string]any) {
			header["format"] = "unknown"
		}, nil)
		if _, err := discoverSamples(path); err == nil {
			t.Fatal("discoverSamples accepted bad format")
		}
	})
	t.Run("file size mismatch", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "bad.wbcorpus")
		writeTestPack(t, path, records, func(header map[string]any) {
			header["file_size"] = 1234
		}, nil)
		if _, err := discoverSamples(path); err == nil {
			t.Fatal("discoverSamples accepted a file size mismatch")
		}
	})
	t.Run("invalid label byte", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "bad.wbcorpus")
		writeTestPack(t, path, records, nil, func(index []byte) {
			index[20] = 9
		})
		if _, err := discoverSamples(path); err == nil {
			t.Fatal("discoverSamples accepted an invalid label byte")
		}
	})
	t.Run("invalid data length", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "bad.wbcorpus")
		writeTestPack(t, path, records, nil, func(index []byte) {
			binary.BigEndian.PutUint32(index[8:12], uint32(maxSampleBytes+1))
		})
		if _, err := discoverSamples(path); err == nil {
			t.Fatal("discoverSamples accepted an oversized record")
		}
	})
	t.Run("overflowing record count", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "bad.wbcorpus")
		maxInt := int(^uint(0) >> 1)
		writeTestPack(t, path, records, func(header map[string]any) {
			header["records"] = maxInt
			header["black"] = maxInt
			header["white"] = 0
		}, nil)
		if _, err := discoverSamples(path); err == nil {
			t.Fatal("discoverSamples accepted an overflowing record count")
		}
	})
}
