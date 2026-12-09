package gitpack

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"

	"gitgateway/internal/model"
)

const (
	objCommit   = 1
	objTree     = 2
	objBlob     = 3
	objTag      = 4
	objOfsDelta = 6
	objRefDelta = 7

	maxSingleObjectBytes      = 16 * 1024 * 1024
	maxTotalUncompressedBytes = 128 * 1024 * 1024
	maxSnippetBytes           = 4096
	maxScanTextBytes          = 512 * 1024
)

// ParsedPush contains ref updates and unpacked Git objects from a receive-pack stream.
type ParsedPush struct {
	RefUpdates []model.RefUpdate
	Commits    []model.CommitRecord
	Files      []model.FileRecord
	PackBytes  int64
}

type rawObject struct {
	offset     int64
	rawType    int
	resolved   int
	data       []byte
	sha1Hex    string
	baseOffset int64
	baseSHA1   string
	isDone     bool
	truncated  bool
}

type countingByteReader struct {
	br     *bufio.Reader
	offset int64
}

func newCountingByteReader(r io.Reader) *countingByteReader {
	return &countingByteReader{br: bufio.NewReaderSize(r, 64*1024)}
}

func (c *countingByteReader) Read(p []byte) (int, error) {
	n, err := c.br.Read(p)
	c.offset += int64(n)
	return n, err
}

func (c *countingByteReader) ReadByte() (byte, error) {
	b, err := c.br.ReadByte()
	if err == nil {
		c.offset++
	}
	return b, err
}

func (c *countingByteReader) Peek(n int) ([]byte, error) {
	return c.br.Peek(n)
}

// ParseReceivePack parses a Git smart receive-pack payload (pkt-line ref commands + optional PACK v2 stream).
func ParseReceivePack(r io.Reader) (*ParsedPush, error) {
	cbr := newCountingByteReader(r)
	out := &ParsedPush{
		RefUpdates: make([]model.RefUpdate, 0),
		Commits:    make([]model.CommitRecord, 0),
		Files:      make([]model.FileRecord, 0),
	}

	firstLine := true
	hasPushOptions := false
	for {
		line, isFlush, err := readPktLine(cbr)
		if err != nil {
			if errors.Is(err, io.EOF) && len(out.RefUpdates) > 0 {
				return out, nil
			}
			return out, fmt.Errorf("read pkt-line: %w", err)
		}
		if isFlush {
			break
		}
		text := strings.TrimRight(string(line), "\r\n")
		if firstLine {
			firstLine = false
			if idx := strings.IndexByte(text, 0); idx >= 0 {
				caps := text[idx+1:]
				text = text[:idx]
				if strings.Contains(caps, "push-options") {
					hasPushOptions = true
				}
			}
		}
		parts := strings.SplitN(text, " ", 3)
		if len(parts) == 3 {
			out.RefUpdates = append(out.RefUpdates, model.RefUpdate{
				OldOID:  parts[0],
				NewOID:  parts[1],
				RefName: parts[2],
			})
		}
	}

	// Check if push-options pkt-lines appear before the PACK header.
	if hasPushOptions {
		peek, err := cbr.Peek(4)
		if err == nil && string(peek) != "PACK" {
			for {
				_, isFlush, err := readPktLine(cbr)
				if err != nil || isFlush {
					break
				}
			}
		}
	}

	// Branch/tag deletion pushes end immediately after 0000 with no PACK payload.
	peek, err := cbr.Peek(4)
	if err != nil {
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		return out, nil
	}
	if string(peek) != "PACK" {
		return out, nil
	}

	packStart := cbr.offset
	var header [12]byte
	if _, err := io.ReadFull(cbr, header[:]); err != nil {
		return out, fmt.Errorf("read pack header: %w", err)
	}
	if string(header[0:4]) != "PACK" {
		return out, fmt.Errorf("invalid pack magic")
	}
	version := binary.BigEndian.Uint32(header[4:8])
	if version != 2 && version != 3 {
		return out, fmt.Errorf("unsupported pack version %d", version)
	}
	numObjects := binary.BigEndian.Uint32(header[8:12])
	if numObjects > 100000 {
		return out, fmt.Errorf("pack object count %d exceeds inspection cap", numObjects)
	}

	objs := make([]*rawObject, 0, numObjects)
	byOffset := make(map[int64]*rawObject, numObjects)
	bySHA := make(map[string]*rawObject, numObjects)
	var totalUncompressed int64

	for i := uint32(0); i < numObjects; i++ {
		if totalUncompressed >= maxTotalUncompressedBytes {
			break
		}
		entryOffset := cbr.offset - packStart
		objType, _, err := readObjectHeader(cbr)
		if err != nil {
			return out, fmt.Errorf("object %d header: %w", i, err)
		}

		obj := &rawObject{
			offset:  entryOffset,
			rawType: objType,
		}

		switch objType {
		case objOfsDelta:
			negOff, err := readOfsDeltaOffset(cbr)
			if err != nil {
				return out, fmt.Errorf("object %d ofs_delta offset: %w", i, err)
			}
			obj.baseOffset = entryOffset - negOff
		case objRefDelta:
			var sha [20]byte
			if _, err := io.ReadFull(cbr, sha[:]); err != nil {
				return out, fmt.Errorf("object %d ref_delta sha: %w", i, err)
			}
			obj.baseSHA1 = hex.EncodeToString(sha[:])
		}

		zr, err := zlib.NewReader(cbr)
		if err != nil {
			return out, fmt.Errorf("object %d zlib init: %w", i, err)
		}
		data, err := io.ReadAll(io.LimitReader(zr, maxSingleObjectBytes+1))
		if err == nil && len(data) > maxSingleObjectBytes {
			// Drain remaining compressed bytes so cbr stays aligned for subsequent objects.
			_, _ = io.Copy(io.Discard, zr)
			data = data[:maxSingleObjectBytes]
			obj.truncated = true
		}
		closeErr := zr.Close()
		if err != nil {
			return out, fmt.Errorf("object %d zlib read: %w", i, err)
		}
		if closeErr != nil {
			return out, fmt.Errorf("object %d zlib close: %w", i, closeErr)
		}

		totalUncompressed += int64(len(data))
		obj.data = data
		if !obj.truncated && objType >= objCommit && objType <= objTag {
			obj.resolved = objType
			obj.sha1Hex = gitObjectSHA1(objType, data)
			obj.isDone = true
			bySHA[obj.sha1Hex] = obj
		}
		byOffset[entryOffset] = obj
		objs = append(objs, obj)
	}

	out.PackBytes = cbr.offset - packStart

	// Multi-pass resolution for intra-pack OFS_DELTA and REF_DELTA chains.
	for pass := 0; pass < 32; pass++ {
		progressed := false
		for _, obj := range objs {
			if obj.isDone {
				continue
			}
			var base *rawObject
			if obj.rawType == objOfsDelta {
				base = byOffset[obj.baseOffset]
			} else if obj.rawType == objRefDelta {
				base = bySHA[obj.baseSHA1]
			}
			if base == nil || !base.isDone {
				continue
			}
			applied, err := applyGitDelta(base.data, obj.data)
			if err != nil {
				continue
			}
			obj.data = applied
			obj.resolved = base.resolved
			obj.sha1Hex = gitObjectSHA1(obj.resolved, obj.data)
			obj.isDone = true
			bySHA[obj.sha1Hex] = obj
			progressed = true
		}
		if !progressed {
			break
		}
	}

	// Reconstruct commits, trees (for full file paths), and blobs.
	treeMap := make(map[string][]treeEntry)
	blobMap := make(map[string]*rawObject)
	for _, obj := range objs {
		if !obj.isDone {
			// Thin-pack unresolved REF_DELTA: extract literal insert runs so new code/secrets are still scanned.
			if obj.rawType == objRefDelta {
				inserts := extractDeltaInserts(obj.data)
				if len(inserts) > 0 {
					isBin := isBinaryData(inserts)
					snippet, fullText := makeTextViews(inserts, isBin)
					out.Files = append(out.Files, model.FileRecord{
						BlobHash: obj.baseSHA1,
						Path:     fmt.Sprintf("<incremental-delta-base:%s>", shortSHA(obj.baseSHA1)),
						Size:     int64(len(inserts)),
						IsBinary: isBin,
						Snippet:  snippet,
						FullText: fullText,
					})
				}
			}
			continue
		}
		switch obj.resolved {
		case objCommit:
			out.Commits = append(out.Commits, parseCommit(obj.sha1Hex, obj.data))
		case objTree:
			treeMap[obj.sha1Hex] = parseTree(obj.data)
		case objBlob:
			blobMap[obj.sha1Hex] = obj
		}
	}

	seenBlobs := make(map[string]bool)
	for _, c := range out.Commits {
		if c.TreeHash != "" {
			walkTree(c.Hash, c.TreeHash, "", treeMap, blobMap, seenBlobs, &out.Files, 0)
		}
	}

	// Include any orphan blobs present in the packfile (e.g. if tree wasn't part of commit or delta base).
	for sha, b := range blobMap {
		if seenBlobs[sha] {
			continue
		}
		isBin := isBinaryData(b.data)
		snippet, fullText := makeTextViews(b.data, isBin)
		out.Files = append(out.Files, model.FileRecord{
			BlobHash: sha,
			Path:     fmt.Sprintf("<blob:%s>", shortSHA(sha)),
			Size:     int64(len(b.data)),
			IsBinary: isBin,
			Snippet:  snippet,
			FullText: fullText,
		})
	}

	return out, nil
}

type treeEntry struct {
	mode string
	name string
	sha1 string
}

func walkTree(commitHash, treeSHA, prefix string, treeMap map[string][]treeEntry, blobMap map[string]*rawObject, seen map[string]bool, files *[]model.FileRecord, depth int) {
	if depth > 40 {
		return
	}
	entries, ok := treeMap[treeSHA]
	if !ok {
		return
	}
	for _, e := range entries {
		fullPath := e.name
		if prefix != "" {
			fullPath = prefix + "/" + e.name
		}
		if e.mode == "40000" || e.mode == "040000" {
			walkTree(commitHash, e.sha1, fullPath, treeMap, blobMap, seen, files, depth+1)
			continue
		}
		if b, exists := blobMap[e.sha1]; exists {
			key := commitHash + ":" + fullPath + ":" + e.sha1
			if seen[key] {
				continue
			}
			seen[key] = true
			seen[e.sha1] = true
			isBin := isBinaryData(b.data)
			snippet, fullText := makeTextViews(b.data, isBin)
			*files = append(*files, model.FileRecord{
				CommitHash: commitHash,
				BlobHash:   e.sha1,
				Path:       fullPath,
				Size:       int64(len(b.data)),
				IsBinary:   isBin,
				Snippet:    snippet,
				FullText:   fullText,
			})
		}
	}
}

func readPktLine(r *countingByteReader) ([]byte, bool, error) {
	var lenHex [4]byte
	if _, err := io.ReadFull(r, lenHex[:]); err != nil {
		return nil, false, err
	}
	n, err := strconv.ParseInt(string(lenHex[:]), 16, 32)
	if err != nil {
		return nil, false, fmt.Errorf("invalid pkt-line length %q", string(lenHex[:]))
	}
	if n == 0 {
		return nil, true, nil
	}
	if n < 4 || n > 65520 {
		return nil, false, fmt.Errorf("invalid pkt-line size %d", n)
	}
	payload := make([]byte, n-4)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, false, err
	}
	return payload, false, nil
}

func readObjectHeader(r io.ByteReader) (int, int64, error) {
	b, err := r.ReadByte()
	if err != nil {
		return 0, 0, err
	}
	objType := int((b >> 4) & 0x07)
	size := int64(b & 0x0f)
	shift := uint(4)
	for b&0x80 != 0 {
		if shift >= 63 {
			return 0, 0, fmt.Errorf("object header varint overflow")
		}
		b, err = r.ReadByte()
		if err != nil {
			return 0, 0, err
		}
		size |= int64(b&0x7f) << shift
		shift += 7
	}
	return objType, size, nil
}

func readOfsDeltaOffset(r io.ByteReader) (int64, error) {
	b, err := r.ReadByte()
	if err != nil {
		return 0, err
	}
	offset := int64(b & 0x7f)
	steps := 0
	for b&0x80 != 0 {
		steps++
		if steps >= 9 {
			return 0, fmt.Errorf("ofs_delta offset varint overflow")
		}
		b, err = r.ReadByte()
		if err != nil {
			return 0, err
		}
		offset = ((offset + 1) << 7) | int64(b&0x7f)
	}
	return offset, nil
}

func applyGitDelta(base, delta []byte) ([]byte, error) {
	pos := 0
	_, n := decodeDeltaSize(delta[pos:])
	if n == 0 {
		return nil, fmt.Errorf("invalid delta base size")
	}
	pos += n
	targetSize, n := decodeDeltaSize(delta[pos:])
	if n == 0 {
		return nil, fmt.Errorf("invalid delta target size")
	}
	pos += n
	if targetSize < 0 || targetSize > maxSingleObjectBytes {
		return nil, fmt.Errorf("delta target size exceeds limit")
	}

	out := make([]byte, 0, targetSize)
	for pos < len(delta) {
		cmd := delta[pos]
		pos++
		if cmd&0x80 != 0 {
			// Copy instruction
			var cpOff, cpSize int
			if cmd&0x01 != 0 && pos < len(delta) {
				cpOff |= int(delta[pos])
				pos++
			}
			if cmd&0x02 != 0 && pos < len(delta) {
				cpOff |= int(delta[pos]) << 8
				pos++
			}
			if cmd&0x04 != 0 && pos < len(delta) {
				cpOff |= int(delta[pos]) << 16
				pos++
			}
			if cmd&0x08 != 0 && pos < len(delta) {
				cpOff |= int(delta[pos]) << 24
				pos++
			}
			if cmd&0x10 != 0 && pos < len(delta) {
				cpSize |= int(delta[pos])
				pos++
			}
			if cmd&0x20 != 0 && pos < len(delta) {
				cpSize |= int(delta[pos]) << 8
				pos++
			}
			if cmd&0x40 != 0 && pos < len(delta) {
				cpSize |= int(delta[pos]) << 16
				pos++
			}
			if cpSize == 0 {
				cpSize = 0x10000
			}
			if cpOff < 0 || cpOff+cpSize > len(base) {
				return nil, fmt.Errorf("delta copy out of range")
			}
			out = append(out, base[cpOff:cpOff+cpSize]...)
		} else if cmd > 0 {
			// Insert literal bytes
			insLen := int(cmd)
			if pos+insLen > len(delta) {
				return nil, fmt.Errorf("delta insert out of range")
			}
			out = append(out, delta[pos:pos+insLen]...)
			pos += insLen
		} else {
			return nil, fmt.Errorf("reserved delta opcode 0")
		}
	}
	return out, nil
}

// extractDeltaInserts pulls literal inserted bytes from an unresolved thin-pack delta.
func extractDeltaInserts(delta []byte) []byte {
	pos := 0
	if _, n := decodeDeltaSize(delta[pos:]); n > 0 {
		pos += n
	} else {
		return nil
	}
	if _, n := decodeDeltaSize(delta[pos:]); n > 0 {
		pos += n
	} else {
		return nil
	}
	var out bytes.Buffer
	for pos < len(delta) {
		cmd := delta[pos]
		pos++
		if cmd&0x80 != 0 {
			for bit := uint(0); bit < 7; bit++ {
				if cmd&(1<<bit) != 0 && pos < len(delta) {
					pos++
				}
			}
		} else if cmd > 0 {
			insLen := int(cmd)
			if pos+insLen > len(delta) {
				break
			}
			out.Write(delta[pos : pos+insLen])
			out.WriteByte('\n')
			pos += insLen
		} else {
			break
		}
	}
	return out.Bytes()
}

func decodeDeltaSize(b []byte) (int, int) {
	var size, shift, i int
	for i < len(b) {
		if shift >= 31 {
			return 0, 0
		}
		c := b[i]
		i++
		size |= int(c&0x7f) << shift
		shift += 7
		if c&0x80 == 0 {
			return size, i
		}
	}
	return 0, 0
}

func gitObjectSHA1(objType int, data []byte) string {
	typeName := "blob"
	switch objType {
	case objCommit:
		typeName = "commit"
	case objTree:
		typeName = "tree"
	case objTag:
		typeName = "tag"
	}
	header := fmt.Sprintf("%s %d\x00", typeName, len(data))
	h := sha1.New()
	h.Write([]byte(header))
	h.Write(data)
	return hex.EncodeToString(h.Sum(nil))
}

func parseCommit(sha string, data []byte) model.CommitRecord {
	c := model.CommitRecord{
		Hash:    sha,
		Parents: make([]string, 0),
	}
	raw := string(data)
	headerPart, msgPart, hasMsg := strings.Cut(raw, "\n\n")
	if hasMsg {
		c.Message = strings.TrimSpace(msgPart)
	}
	for _, line := range strings.Split(headerPart, "\n") {
		switch {
		case strings.HasPrefix(line, "tree "):
			c.TreeHash = strings.TrimSpace(strings.TrimPrefix(line, "tree "))
		case strings.HasPrefix(line, "parent "):
			c.Parents = append(c.Parents, strings.TrimSpace(strings.TrimPrefix(line, "parent ")))
		case strings.HasPrefix(line, "author "):
			c.AuthorName, c.AuthorEmail, c.AuthorTime = parseIdentityLine(strings.TrimPrefix(line, "author "))
		case strings.HasPrefix(line, "committer "):
			c.CommitterName, c.CommitterEmail, _ = parseIdentityLine(strings.TrimPrefix(line, "committer "))
		}
	}
	return c
}

func parseIdentityLine(s string) (name, email, ts string) {
	lt := strings.IndexByte(s, '<')
	gt := strings.IndexByte(s, '>')
	if lt >= 0 && gt > lt {
		name = strings.TrimSpace(s[:lt])
		email = strings.TrimSpace(s[lt+1 : gt])
		ts = strings.TrimSpace(s[gt+1:])
	} else {
		name = strings.TrimSpace(s)
	}
	return
}

func parseTree(data []byte) []treeEntry {
	var entries []treeEntry
	pos := 0
	for pos < len(data) {
		space := bytes.IndexByte(data[pos:], ' ')
		if space < 0 {
			break
		}
		mode := string(data[pos : pos+space])
		pos += space + 1
		nul := bytes.IndexByte(data[pos:], 0)
		if nul < 0 {
			break
		}
		name := string(data[pos : pos+nul])
		pos += nul + 1
		if pos+20 > len(data) {
			break
		}
		sha := hex.EncodeToString(data[pos : pos+20])
		pos += 20
		entries = append(entries, treeEntry{
			mode: mode,
			name: name,
			sha1: sha,
		})
	}
	return entries
}

func isBinaryData(b []byte) bool {
	sample := b
	if len(sample) > 8000 {
		sample = sample[:8000]
	}
	if bytes.IndexByte(sample, 0) >= 0 {
		return true
	}
	return !utf8.Valid(sample)
}

func makeTextViews(b []byte, isBin bool) (snippet, fullText string) {
	if isBin {
		return fmt.Sprintf("<binary payload: %d bytes>", len(b)), ""
	}
	if len(b) > maxScanTextBytes {
		fullText = string(b[:maxScanTextBytes])
	} else {
		fullText = string(b)
	}
	if len(fullText) > maxSnippetBytes {
		snippet = fullText[:maxSnippetBytes] + "\n... [truncated]"
	} else {
		snippet = fullText
	}
	return snippet, fullText
}

func shortSHA(s string) string {
	if len(s) > 10 {
		return s[:10]
	}
	return s
}
