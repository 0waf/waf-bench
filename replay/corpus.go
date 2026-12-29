package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const (
	labelBlack = "black"
	labelWhite = "white"

	exclusionMissingBodyFraming = "missing_body_framing"
	exclusionURLFragment        = "url_fragment"

	corpusPackMagic          = "WBCORP01"
	corpusPackFormat         = "waf-bench-corpus-v1"
	corpusPackHeaderSize     = 4096
	corpusPackIndexEntrySize = 24

	maxSampleBytes           = 128 << 20
	maxKeepaliveRequestBytes = 64 << 10
	maxKeepaliveHeaderLines  = 128
	maxKeepaliveHeaderLine   = 16 << 10
)

// Sample is one raw HTTP request in an external corpus. Packs use PackPath
// plus Offset/Size; directory corpora use Path.
type Sample struct {
	ID       string
	Path     string
	Label    string
	Size     int64
	PackPath string
	Offset   int64
}

type corpusPackHeader struct {
	Format         string `json:"format"`
	Records        int    `json:"records"`
	Black          int    `json:"black"`
	White          int    `json:"white"`
	DataOffset     int64  `json:"data_offset"`
	DataBytes      int64  `json:"data_bytes"`
	IdsOffset      int64  `json:"ids_offset"`
	IdsBytes       int64  `json:"ids_bytes"`
	IndexOffset    int64  `json:"index_offset"`
	IndexEntrySize int    `json:"index_entry_size"`
	FileSize       int64  `json:"file_size"`
}

type headerLine struct {
	Start      int
	End        int // exclusive, including its line ending
	ContentEnd int // exclusive, excluding the line ending
	Colon      int // absolute index of ':' or -1 when absent
}

type requestMeta struct {
	Method         []byte
	Target         []byte
	Version        []byte
	Headers        []headerLine
	HeaderStart    int
	EmptyLineStart int
	HeaderEnd      int // first byte after the header terminator, or -1
	LineEOL        []byte
}

func discoverSamples(root string) ([]Sample, error) {
	info, err := os.Stat(root)
	if err != nil {
		return nil, fmt.Errorf("corpus root: %w", err)
	}
	if info.Mode().IsRegular() {
		return discoverPackSamples(root, info.Size())
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("corpus root is not a directory or corpus pack: %s", root)
	}

	var samples []Sample
	err = filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		if !entry.Type().IsRegular() {
			return nil
		}
		var label string
		switch filepath.Ext(entry.Name()) {
		case ".black":
			label = labelBlack
		case ".white":
			label = labelWhite
		default:
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		samples = append(samples, Sample{
			ID:    filepath.ToSlash(rel),
			Path:  path,
			Label: label,
			Size:  info.Size(),
		})
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("discover corpus samples: %w", err)
	}
	if len(samples) == 0 {
		return nil, fmt.Errorf("no .black or .white samples found under %s", root)
	}
	sort.Slice(samples, func(i, j int) bool {
		return samples[i].ID < samples[j].ID
	})
	return samples, nil
}

func discoverPackSamples(packPath string, fileSize int64) ([]Sample, error) {
	file, err := os.Open(packPath)
	if err != nil {
		return nil, fmt.Errorf("open corpus pack: %w", err)
	}
	defer file.Close()

	if fileSize < int64(12+corpusPackHeaderSize) {
		return nil, fmt.Errorf("corpus pack is too small: %s", packPath)
	}
	prefix := make([]byte, 12)
	if _, err := io.ReadFull(file, prefix); err != nil {
		return nil, fmt.Errorf("read corpus pack prefix: %w", err)
	}
	if string(prefix[:8]) != corpusPackMagic {
		return nil, fmt.Errorf("not a waf-bench corpus pack: %s", packPath)
	}
	headerLen := int(binary.BigEndian.Uint32(prefix[8:12]))
	if headerLen != corpusPackHeaderSize {
		return nil, fmt.Errorf("unsupported corpus pack header length: %d", headerLen)
	}
	rawHeader := make([]byte, headerLen)
	if _, err := io.ReadFull(file, rawHeader); err != nil {
		return nil, fmt.Errorf("read corpus pack header: %w", err)
	}
	var header corpusPackHeader
	if err := json.Unmarshal(bytes.TrimRight(rawHeader, " "), &header); err != nil {
		return nil, fmt.Errorf("decode corpus pack header: %w", err)
	}
	if header.Format != corpusPackFormat {
		return nil, fmt.Errorf("unsupported corpus pack format: %q", header.Format)
	}
	if header.Records <= 0 {
		return nil, errors.New("corpus pack has no records")
	}
	if header.Black < 0 || header.White < 0 ||
		header.Black > header.Records || header.White > header.Records ||
		header.Records-header.Black != header.White {
		return nil, errors.New("corpus pack label counts are inconsistent")
	}
	if header.IndexEntrySize != corpusPackIndexEntrySize {
		return nil, fmt.Errorf("unsupported corpus pack index entry size: %d", header.IndexEntrySize)
	}
	if header.DataOffset < int64(12+corpusPackHeaderSize) ||
		header.DataBytes < 0 ||
		header.IdsBytes < 0 ||
		header.DataOffset > fileSize ||
		header.DataBytes > fileSize-header.DataOffset ||
		header.FileSize != fileSize {
		return nil, errors.New("corpus pack sections are inconsistent")
	}
	idsOffset := header.DataOffset + header.DataBytes
	if header.IdsOffset != idsOffset || header.IdsBytes > fileSize-idsOffset {
		return nil, errors.New("corpus pack sections are inconsistent")
	}
	indexOffset := idsOffset + header.IdsBytes
	if header.IndexOffset != indexOffset || header.IndexOffset > fileSize {
		return nil, errors.New("corpus pack sections are inconsistent")
	}
	expectedIndexBytes := fileSize - header.IndexOffset
	if expectedIndexBytes <= 0 ||
		expectedIndexBytes%corpusPackIndexEntrySize != 0 ||
		expectedIndexBytes/corpusPackIndexEntrySize != int64(header.Records) {
		return nil, errors.New("corpus pack index section does not cover the file")
	}
	if header.IdsBytes > 1<<31 {
		return nil, errors.New("corpus pack ids section is too large")
	}
	if expectedIndexBytes > maxSampleBytes {
		return nil, fmt.Errorf("corpus pack index exceeds %d bytes", maxSampleBytes)
	}

	idBlob := make([]byte, header.IdsBytes)
	if _, err := file.ReadAt(idBlob, header.IdsOffset); err != nil {
		return nil, fmt.Errorf("read corpus pack ids: %w", err)
	}
	indexBytes := make([]byte, expectedIndexBytes)
	if _, err := file.ReadAt(indexBytes, header.IndexOffset); err != nil {
		return nil, fmt.Errorf("read corpus pack index: %w", err)
	}

	samples := make([]Sample, 0, header.Records)
	for i := 0; i < header.Records; i++ {
		entry := indexBytes[i*corpusPackIndexEntrySize : (i+1)*corpusPackIndexEntrySize]
		dataOffset := binary.BigEndian.Uint64(entry[0:8])
		dataLength := binary.BigEndian.Uint32(entry[8:12])
		idOffset := binary.BigEndian.Uint32(entry[12:16])
		idLength := binary.BigEndian.Uint32(entry[16:20])
		labelByte := entry[20]
		if labelByte > 1 {
			return nil, fmt.Errorf("corpus pack record %d has invalid label byte %d", i, labelByte)
		}
		if dataLength == 0 || int64(dataLength) > maxSampleBytes {
			return nil, fmt.Errorf("corpus pack record %d has invalid length %d", i, dataLength)
		}
		if idLength == 0 || int64(idOffset)+int64(idLength) > int64(len(idBlob)) {
			return nil, fmt.Errorf("corpus pack record %d has invalid id range", i)
		}
		if dataOffset > uint64(header.DataBytes) ||
			uint64(dataLength) > uint64(header.DataBytes)-dataOffset {
			return nil, fmt.Errorf("corpus pack record %d has invalid data range", i)
		}
		idStart := int(idOffset)
		idEnd := idStart + int(idLength)
		label := labelWhite
		if labelByte == 1 {
			label = labelBlack
		}
		samples = append(samples, Sample{
			ID:       string(idBlob[idStart:idEnd]),
			Path:     packPath,
			Label:    label,
			Size:     int64(dataLength),
			PackPath: packPath,
			Offset:   header.DataOffset + int64(dataOffset),
		})
	}
	return samples, nil
}

func countLabels(samples []Sample) (black, white int) {
	for _, sample := range samples {
		switch sample.Label {
		case labelBlack:
			black++
		case labelWhite:
			white++
		}
	}
	return black, white
}

// selectProportional implements deterministic proportional selection:
// floor shares plus largest remainder, evenly strided within each label,
// then restored sorted-ID order.
func selectProportional(samples []Sample, limit int) []Sample {
	if limit <= 0 || limit >= len(samples) {
		return append([]Sample(nil), samples...)
	}

	black := make([]Sample, 0, len(samples))
	white := make([]Sample, 0, len(samples))
	for _, sample := range samples {
		if sample.Label == labelBlack {
			black = append(black, sample)
		} else {
			white = append(white, sample)
		}
	}

	shareBlack := float64(limit) * float64(len(black)) / float64(len(samples))
	shareWhite := float64(limit) * float64(len(white)) / float64(len(samples))
	nBlack := int(math.Floor(shareBlack))
	nWhite := int(math.Floor(shareWhite))
	for nBlack+nWhite < limit {
		gapBlack := shareBlack - float64(nBlack)
		gapWhite := shareWhite - float64(nWhite)
		switch {
		case nBlack < len(black) && (gapBlack >= gapWhite || nWhite >= len(white)):
			nBlack++
		case nWhite < len(white):
			nWhite++
		default:
			goto selected
		}
	}

selected:
	selected := make([]Sample, 0, nBlack+nWhite)
	for _, index := range evenlyIndices(len(black), nBlack) {
		selected = append(selected, black[index])
	}
	for _, index := range evenlyIndices(len(white), nWhite) {
		selected = append(selected, white[index])
	}
	sort.Slice(selected, func(i, j int) bool {
		return selected[i].ID < selected[j].ID
	})
	return selected
}

func evenlyIndices(length, count int) []int {
	if count <= 0 || length <= 0 {
		return nil
	}
	if count >= length {
		out := make([]int, length)
		for i := range out {
			out[i] = i
		}
		return out
	}
	out := make([]int, 0, count)
	for i := 0; i < count; i++ {
		out = append(out, i*length/count)
	}
	return out
}

func readSampleFile(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("sample is not a regular file: %s", path)
	}
	if info.Size() > maxSampleBytes {
		return nil, fmt.Errorf("sample exceeds %d bytes: %s", maxSampleBytes, path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(data) > maxSampleBytes {
		return nil, fmt.Errorf("sample exceeds %d bytes: %s", maxSampleBytes, path)
	}
	return data, nil
}

func readSampleAt(file *os.File, path string, offset, size int64) ([]byte, error) {
	if offset < 0 || size <= 0 || size > maxSampleBytes {
		return nil, fmt.Errorf("invalid corpus pack range for %s: offset=%d size=%d", path, offset, size)
	}
	data := make([]byte, size)
	read, err := file.ReadAt(data, offset)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if int64(read) != size {
		return nil, fmt.Errorf("short corpus pack read for %s: got %d, want %d", path, read, size)
	}
	return data, nil
}

type sampleLoader struct {
	pack     *os.File
	packPath string
}

func newSampleLoader(samples []Sample) (*sampleLoader, error) {
	packPath := ""
	for _, sample := range samples {
		if sample.PackPath == "" {
			continue
		}
		if packPath == "" {
			packPath = sample.PackPath
		} else if sample.PackPath != packPath {
			return nil, errors.New("selected samples span multiple corpus packs")
		}
	}
	if packPath == "" {
		return &sampleLoader{}, nil
	}
	file, err := os.Open(packPath)
	if err != nil {
		return nil, fmt.Errorf("open corpus pack: %w", err)
	}
	return &sampleLoader{pack: file, packPath: packPath}, nil
}

func (l *sampleLoader) close() {
	if l != nil && l.pack != nil {
		_ = l.pack.Close()
		l.pack = nil
	}
}

func (l *sampleLoader) read(sample Sample) ([]byte, error) {
	if sample.PackPath == "" {
		return readSampleFile(sample.Path)
	}
	if l == nil || l.pack == nil || sample.PackPath != l.packPath {
		return nil, fmt.Errorf("corpus pack is not open for %s", sample.PackPath)
	}
	return readSampleAt(l.pack, sample.PackPath, sample.Offset, sample.Size)
}

func fallbackRequestLine(line []byte) (method, target, version []byte) {
	parts := bytes.SplitN(line, []byte(" "), 3)
	if len(parts) > 0 {
		method = parts[0]
	}
	if len(parts) > 1 {
		target = parts[1]
	}
	if len(parts) > 2 {
		version = parts[2]
	}
	return method, target, version
}

func parseRequestMeta(raw []byte) requestMeta {
	meta := requestMeta{
		HeaderStart:    -1,
		EmptyLineStart: -1,
		HeaderEnd:      -1,
	}
	nl := bytes.IndexByte(raw, '\n')
	lineEnd := len(raw)
	if nl >= 0 {
		lineEnd = nl
	}
	line := raw[:lineEnd]
	if len(line) > 0 && line[len(line)-1] == '\r' {
		line = line[:len(line)-1]
		meta.LineEOL = []byte("\r\n")
	} else if nl >= 0 {
		meta.LineEOL = []byte("\n")
	}

	var method, target, version []byte
	if vpos := bytes.LastIndex(line, []byte(" HTTP/")); vpos >= 0 {
		head := line[:vpos]
		if sp := bytes.IndexByte(head, ' '); sp >= 0 {
			method = head[:sp]
			target = head[sp+1:]
			version = line[vpos+1:]
		} else {
			method, target, version = fallbackRequestLine(line)
		}
	} else {
		method, target, version = fallbackRequestLine(line)
	}
	meta.Method = method
	meta.Target = target
	meta.Version = version
	if nl < 0 {
		return meta
	}

	pos := nl + 1
	meta.HeaderStart = pos
	for pos < len(raw) {
		npos := bytes.IndexByte(raw[pos:], '\n')
		var nextPos int
		var newlinePos int
		if npos < 0 {
			nextPos = len(raw)
			newlinePos = len(raw)
		} else {
			nextPos = pos + npos + 1
			newlinePos = pos + npos
		}
		contentEnd := newlinePos
		if contentEnd > pos && raw[contentEnd-1] == '\r' {
			contentEnd--
		}
		if contentEnd == pos {
			meta.EmptyLineStart = pos
			meta.HeaderEnd = nextPos
			break
		}
		colon := bytes.IndexByte(raw[pos:contentEnd], ':')
		absColon := -1
		if colon >= 0 {
			absColon = pos + colon
		}
		meta.Headers = append(meta.Headers, headerLine{
			Start:      pos,
			End:        nextPos,
			ContentEnd: contentEnd,
			Colon:      absColon,
		})
		if npos < 0 {
			break
		}
		pos = nextPos
	}
	return meta
}

func effectiveExclusion(raw []byte) string {
	return effectiveExclusionWithMeta(raw, parseRequestMeta(raw))
}

func effectiveExclusionWithMeta(raw []byte, meta requestMeta) string {
	if bytes.Contains(meta.Target, []byte("#")) {
		return exclusionURLFragment
	}
	method := bytes.ToUpper(meta.Method)
	if !bytes.Equal(method, []byte("POST")) && !bytes.Equal(method, []byte("PUT")) {
		return ""
	}
	hasContentLength := false
	hasTransferEncoding := false
	for _, header := range meta.Headers {
		if header.Colon < 0 {
			continue
		}
		name := raw[header.Start:header.Colon]
		switch {
		case bytes.EqualFold(name, []byte("Content-Length")):
			hasContentLength = true
		case bytes.EqualFold(name, []byte("Transfer-Encoding")):
			hasTransferEncoding = true
		}
	}
	if !hasContentLength && !hasTransferEncoding {
		return exclusionMissingBodyFraming
	}
	return ""
}

func hasToken(value []byte, token string) bool {
	for _, part := range bytes.Split(value, []byte(",")) {
		if bytes.EqualFold(bytes.Trim(part, " \t"), []byte(token)) {
			return true
		}
	}
	return false
}

// requestNeedsWriteHalfClose reports whether the client must half-close its
// write side after sending the raw bytes so the server does not wait forever
// for a body the corpus sample does not contain. Complete HTTP requests keep
// their write side open until the response is read; half-closing an otherwise
// complete request makes NGINX treat it as a prematurely closed client.
func requestNeedsWriteHalfClose(raw []byte, meta requestMeta) bool {
	if meta.HeaderEnd < 0 {
		return true
	}
	hasContentLength := false
	contentLength := ""
	contentLengthConflict := false
	hasTransferEncoding := false
	chunked := false
	for _, header := range meta.Headers {
		if header.Colon < 0 {
			continue
		}
		name := raw[header.Start:header.Colon]
		value := strings.TrimSpace(string(raw[header.Colon+1 : header.ContentEnd]))
		switch {
		case bytes.EqualFold(name, []byte("Content-Length")):
			hasContentLength = true
			for _, part := range strings.Split(value, ",") {
				part = strings.TrimSpace(part)
				if part == "" {
					contentLengthConflict = true
					continue
				}
				for _, c := range part {
					if c < '0' || c > '9' {
						contentLengthConflict = true
					}
				}
				if contentLengthConflict {
					continue
				}
				if contentLength != "" && contentLength != part {
					contentLengthConflict = true
					continue
				}
				contentLength = part
			}
		case bytes.EqualFold(name, []byte("Transfer-Encoding")):
			hasTransferEncoding = true
			if hasToken([]byte(value), "chunked") {
				chunked = true
			}
		}
	}
	if hasTransferEncoding {
		if !chunked {
			// Invalid transfer framing is rejected by NGINX from the headers.
			return false
		}
		return !chunkedBodyComplete(raw[meta.HeaderEnd:])
	}
	if hasContentLength {
		if contentLengthConflict || contentLength == "" {
			// Invalid or conflicting Content-Length is rejected from the headers.
			return false
		}
		length, err := strconv.ParseInt(contentLength, 10, 64)
		if err != nil || length < 0 {
			return false
		}
		return int64(len(raw)-meta.HeaderEnd) < length
	}
	// Without Content-Length or Transfer-Encoding, NGINX considers the request
	// complete at the header terminator and does not wait for remaining bytes.
	return false
}

func chunkedBodyConsumed(body []byte) (int, bool) {
	pos := 0
	for {
		nl := bytes.IndexByte(body[pos:], '\n')
		if nl < 0 {
			return 0, false
		}
		lineEnd := pos + nl
		line := body[pos:lineEnd]
		if len(line) > 0 && line[len(line)-1] == '\r' {
			line = line[:len(line)-1]
		}
		pos = lineEnd + 1
		if semicolon := bytes.IndexByte(line, ';'); semicolon >= 0 {
			line = line[:semicolon]
		}
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			return 0, false
		}
		size, err := strconv.ParseUint(string(line), 16, 64)
		if err != nil {
			return 0, false
		}
		if size == 0 {
			for {
				trailerEnd := bytes.IndexByte(body[pos:], '\n')
				if trailerEnd < 0 {
					return 0, false
				}
				trailerLineEnd := pos + trailerEnd
				trailer := body[pos:trailerLineEnd]
				if len(trailer) > 0 && trailer[len(trailer)-1] == '\r' {
					trailer = trailer[:len(trailer)-1]
				}
				pos = trailerLineEnd + 1
				if len(trailer) == 0 {
					return pos, true
				}
			}
		}
		if size > uint64(len(body)-pos) {
			return 0, false
		}
		pos += int(size)
		if pos >= len(body) {
			return 0, false
		}
		if body[pos] == '\r' && pos+1 < len(body) && body[pos+1] == '\n' {
			pos += 2
		} else if body[pos] == '\n' {
			pos++
		} else {
			return 0, false
		}
	}
}

func chunkedBodyComplete(body []byte) bool {
	_, complete := chunkedBodyConsumed(body)
	return complete
}

func requestCanReuseConnection(raw []byte, meta requestMeta) bool {
	if meta.HeaderEnd < 0 || meta.HeaderEnd > len(raw) {
		return false
	}
	if !bytes.Equal(meta.Version, []byte("HTTP/1.1")) {
		return false
	}
	if len(meta.Method) == 0 || len(meta.Target) == 0 ||
		bytes.EqualFold(meta.Method, []byte("CONNECT")) {
		return false
	}
	lineEnd := bytes.IndexByte(raw, '\n')
	if lineEnd < 0 {
		return false
	}
	line := raw[:lineEnd]
	if len(line) > 0 && line[len(line)-1] == '\r' {
		line = line[:len(line)-1]
	}
	parts := bytes.Split(line, []byte(" "))
	if len(parts) != 3 || len(parts[0]) == 0 || len(parts[1]) == 0 ||
		!bytes.Equal(parts[2], []byte("HTTP/1.1")) {
		return false
	}
	for _, b := range parts[0] {
		if !isTokenByte(b) {
			return false
		}
	}

	hosts := 0
	contentLengths := 0
	contentLength := int64(-1)
	transferEncodings := 0
	chunked := false
	for _, header := range meta.Headers {
		if header.Colon <= header.Start {
			return false
		}
		name := raw[header.Start:header.Colon]
		if !validHeaderName(name) {
			return false
		}
		value := raw[header.Colon+1 : header.ContentEnd]
		for _, b := range value {
			if (b < 0x20 && b != '\t') || b == 0x7f {
				return false
			}
		}
		trimmed := bytes.Trim(value, " \t")
		switch {
		case bytes.EqualFold(name, []byte("Host")):
			hosts++
			if len(trimmed) == 0 {
				return false
			}
		case bytes.EqualFold(name, []byte("Content-Length")):
			contentLengths++
			if contentLengths > 1 || len(trimmed) == 0 {
				return false
			}
			for _, b := range trimmed {
				if b < '0' || b > '9' {
					return false
				}
			}
			length, err := strconv.ParseInt(string(trimmed), 10, 64)
			if err != nil || length < 0 {
				return false
			}
			contentLength = length
		case bytes.EqualFold(name, []byte("Transfer-Encoding")):
			transferEncodings++
			if transferEncodings > 1 || !bytes.EqualFold(trimmed, []byte("chunked")) {
				return false
			}
			chunked = true
		}
	}
	if hosts != 1 {
		return false
	}
	if contentLengths > 0 && transferEncodings > 0 {
		return false
	}
	body := raw[meta.HeaderEnd:]
	if transferEncodings > 0 {
		if !chunked {
			return false
		}
		consumed, complete := chunkedBodyConsumed(body)
		return complete && consumed == len(body)
	}
	if contentLengths > 0 {
		return contentLength == int64(len(body))
	}
	return len(body) == 0
}

// normalizeConnectionKeepAlive returns a request whose Connection header is
// normalized to "keep-alive" on a single header line. The request line, target,
// every other header, and the body are copied byte-for-byte. Requests without a
// header terminator are returned unchanged.
func normalizeConnectionKeepAlive(raw []byte) []byte {
	meta := parseRequestMeta(raw)
	if meta.HeaderStart < 0 || meta.EmptyLineStart < 0 || meta.HeaderEnd < 0 {
		return raw
	}
	eol := raw[meta.EmptyLineStart:meta.HeaderEnd]
	if len(eol) == 0 {
		return raw
	}
	out := make([]byte, 0, len(raw)+len("Connection: keep-alive")+len(eol))
	out = append(out, raw[:meta.HeaderStart]...)
	replaced := false
	for _, header := range meta.Headers {
		if header.Colon >= 0 &&
			bytes.EqualFold(raw[header.Start:header.Colon], []byte("Connection")) {
			if replaced {
				continue
			}
			out = append(out, raw[header.Start:header.Colon]...)
			out = append(out, []byte(": keep-alive")...)
			out = append(out, raw[header.ContentEnd:header.End]...)
			replaced = true
			continue
		}
		out = append(out, raw[header.Start:header.End]...)
	}
	if !replaced {
		out = append(out, []byte("Connection: keep-alive")...)
		out = append(out, eol...)
	}
	out = append(out, raw[meta.EmptyLineStart:]...)
	return out
}

func isTokenByte(b byte) bool {
	if (b >= '0' && b <= '9') || (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') {
		return true
	}
	switch b {
	case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		return true
	}
	return false
}

func validHeaderName(name []byte) bool {
	if len(name) == 0 {
		return false
	}
	for _, b := range name {
		if !isTokenByte(b) {
			return false
		}
	}
	return true
}

// cleanKeepaliveGET reports whether raw is a small, well-framed, bodyless
// HTTP/1.1 GET that can be replayed repeatedly over a persistent connection
// without changing its bytes.
func cleanKeepaliveGET(raw []byte) (string, bool) {
	if len(raw) == 0 || len(raw) > maxKeepaliveRequestBytes {
		return "", false
	}
	if !bytes.HasSuffix(raw, []byte("\r\n\r\n")) {
		return "", false
	}
	meta := parseRequestMeta(raw)
	if meta.HeaderEnd != len(raw) || meta.HeaderStart < 0 {
		return "", false
	}
	if !bytes.Equal(meta.Method, []byte("GET")) ||
		!bytes.Equal(meta.Version, []byte("HTTP/1.1")) {
		return "", false
	}
	if len(meta.Target) == 0 || meta.Target[0] != '/' {
		return "", false
	}
	if bytes.ContainsAny(meta.Target, "#") {
		return "", false
	}
	for _, b := range meta.Target {
		if b <= 0x20 || b == 0x7f {
			return "", false
		}
	}
	if len(meta.Headers) == 0 || len(meta.Headers) > maxKeepaliveHeaderLines {
		return "", false
	}
	if !bytes.Equal(meta.LineEOL, []byte("\r\n")) {
		return "", false
	}
	hasHost := false
	for _, header := range meta.Headers {
		if header.Colon < 0 || header.ContentEnd-header.Start > maxKeepaliveHeaderLine {
			return "", false
		}
		if !bytes.Equal(raw[header.ContentEnd:header.End], []byte("\r\n")) {
			return "", false
		}
		name := raw[header.Start:header.Colon]
		if !validHeaderName(name) {
			return "", false
		}
		value := raw[header.Colon+1 : header.ContentEnd]
		for _, b := range value {
			if (b < 0x20 && b != '\t') || b == 0x7f {
				return "", false
			}
		}
		trimmed := bytes.Trim(value, " \t")
		switch {
		case bytes.EqualFold(name, []byte("Host")):
			if hasHost || len(trimmed) == 0 {
				return "", false
			}
			hasHost = true
		case bytes.EqualFold(name, []byte("Content-Length")):
			if !bytes.Equal(trimmed, []byte("0")) {
				return "", false
			}
		case bytes.EqualFold(name, []byte("Transfer-Encoding")),
			bytes.EqualFold(name, []byte("Upgrade")),
			bytes.EqualFold(name, []byte("Expect")):
			return "", false
		case bytes.EqualFold(name, []byte("Connection")):
			if hasToken(value, "close") || hasToken(value, "upgrade") {
				return "", false
			}
		}
	}
	if !hasHost {
		return "", false
	}
	return "GET", true
}

// KeepaliveSample is a deterministic, byte-preserved corpus sample selected for
// the persistent-connection RPS scenario.
type KeepaliveSample struct {
	Sample Sample
	Wire   []byte
	Method string
}

func selectKeepaliveSamples(samples []Sample, maxTotal int) ([]KeepaliveSample, error) {
	if maxTotal <= 0 {
		return nil, errors.New("keepalive sample count must be positive")
	}
	loader, err := newSampleLoader(samples)
	if err != nil {
		return nil, err
	}
	defer loader.close()
	var black, white []KeepaliveSample
	for _, sample := range samples {
		if sample.Size > maxKeepaliveRequestBytes {
			continue
		}
		raw, err := loader.read(sample)
		if err != nil {
			return nil, fmt.Errorf("read corpus sample %s: %w", sample.ID, err)
		}
		method, ok := cleanKeepaliveGET(raw)
		if !ok {
			continue
		}
		item := KeepaliveSample{Sample: sample, Wire: raw, Method: method}
		if sample.Label == labelBlack {
			black = append(black, item)
		} else {
			white = append(white, item)
		}
	}
	if len(black)+len(white) == 0 {
		return nil, errors.New("no clean bodyless HTTP/1.1 GET samples available for keep-alive replay")
	}

	half := maxTotal / 2
	nBlack := min(len(black), half)
	nWhite := min(len(white), half)
	remaining := maxTotal - nBlack - nWhite
	if remaining > 0 && nBlack < len(black) {
		add := min(remaining, len(black)-nBlack)
		nBlack += add
		remaining -= add
	}
	if remaining > 0 && nWhite < len(white) {
		add := min(remaining, len(white)-nWhite)
		nWhite += add
	}

	selected := make([]KeepaliveSample, 0, nBlack+nWhite)
	for _, index := range evenlyIndices(len(black), nBlack) {
		selected = append(selected, black[index])
	}
	for _, index := range evenlyIndices(len(white), nWhite) {
		selected = append(selected, white[index])
	}
	sort.Slice(selected, func(i, j int) bool {
		return selected[i].Sample.ID < selected[j].Sample.ID
	})
	return selected, nil
}
