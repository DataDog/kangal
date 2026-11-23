// Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
// This product includes software developed at Datadog (https://www.datadoghq.com/) Copyright 2025-Present Datadog, Inc.

//go:build darwin

package filesystem

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"unicode/utf8"
)

const (
	gzipHeaderBase  = 10
	gzipFlagExtra   = 1 << 2
	gzipFlagName    = 1 << 3
	gzipFlagComment = 1 << 4

	dlsHeaderSize        = 12
	fseventsPageLimit    = 64 << 20
	fseventsPreviewLimit = 4 << 10
	consumeBufferSize    = 64 << 10
	// fseventsRawExcerptLimit is the BOUNDS "Raw diagnostic excerpt" row: the
	// journal bytes a gzip_header or gzip_stream diagnostic reads and keeps.
	fseventsRawExcerptLimit = 64 << 10
)

type dlsVersion uint8

const (
	dlsVersionUnknown dlsVersion = iota
	dlsVersion1
	dlsVersion2
	dlsVersion3
)

type parsedPage struct {
	Index              int
	Version            dlsVersion
	Magic              string
	UnknownHeaderValue uint32
	DeclaredSize       uint32
	AvailableSize      int
	DecompressedOffset int64
	Complete           bool
	Events             int
	Malformed          int
}

type parsedGZIPHeader struct {
	Flags      byte
	ModTime    uint32 // Raw gzip MTIME in Unix seconds; zero means unavailable.
	ExtraFlags byte
	OS         byte
	Name       string
	Comment    string
	Extra      []byte
}

type parsedGZIPMember struct {
	Index              int
	CompressedOffset   int64
	CompressedLength   int64
	DecompressedOffset int64
	DecompressedLength int64
	Complete           bool
	Header             parsedGZIPHeader
}

type parsedEvent struct {
	PageIndex          int
	DLSVersion         dlsVersion
	DecompressedOffset int64
	RecordLength       int
	Path               string
	PathRaw            []byte
	PathValidUTF8      bool
	EventID            uint64
	Flags              uint32
	NodeID             *int64
	DLS3Trailing       *uint32
}

type parseIssue struct {
	RecordKind         string
	Stage              string
	Message            string
	PageIndex          int
	DecompressedOffset int64
	Raw                []byte
	RawTotalLength     int64
	RawSHA256          string
	RawTruncated       bool
}

type parserCallbacks struct {
	OnMember func(*parsedGZIPMember) error
	OnPage   func(*parsedPage) error
	OnEvent  func(*parsedEvent) error
	OnIssue  func(parseIssue) error
}

type parserStats struct {
	GZIPMembers       int
	Pages             int
	Events            int
	Malformed         int
	Unsupported       int
	DecompressedBytes int64
}

// contextReader checks the context before every Read, making the parse
// cancelable even though gzip decompression itself is not context-aware.
type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

// evidenceReader hashes and retains a bounded prefix of input as it is
// consumed, so parser failures retain reproducible raw evidence.
type evidenceReader struct {
	r       io.Reader
	digest  hash.Hash
	preview []byte
	total   int64
}

func newEvidenceReader(r io.Reader) *evidenceReader {
	return &evidenceReader{r: r, digest: sha256.New()}
}

func (r *evidenceReader) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	if n > 0 {
		_, _ = r.digest.Write(p[:n])
		r.total += int64(n)
		if len(r.preview) < fseventsPreviewLimit {
			take := n
			if take > fseventsPreviewLimit-len(r.preview) {
				take = fseventsPreviewLimit - len(r.preview)
			}
			r.preview = append(r.preview, p[:take]...)
		}
	}
	return n, err
}

// issueEvidence attaches the consumed-byte evidence to issue.
func (r *evidenceReader) issueEvidence(issue *parseIssue) {
	issue.Raw = bytes.Clone(r.preview)
	issue.RawTotalLength = r.total
	issue.RawSHA256 = hex.EncodeToString(r.digest.Sum(nil))
	issue.RawTruncated = r.total > int64(len(r.preview))
}

// memberCallbackError distinguishes output rejection from malformed gzip
// input. Callers must return it without emitting a parser diagnostic.
type memberCallbackError struct{ Err error }

func (e memberCallbackError) Error() string { return e.Err.Error() }

func (e memberCallbackError) Unwrap() error { return e.Err }

// gzipMemberReader exposes concatenated gzip members as one decompressed
// stream while retaining each member boundary and header.
type gzipMemberReader struct {
	ctx               context.Context
	compressed        *evidenceReader
	buffered          *bufio.Reader
	zr                *gzip.Reader
	onMember          func(*parsedGZIPMember) error
	stats             *parserStats
	current           *parsedGZIPMember
	nextIndex         int
	decompressedTotal int64
	pendingErr        error
	done              bool
}

func newGZIPMemberReader(
	ctx context.Context,
	compressed *evidenceReader,
	onMember func(*parsedGZIPMember) error,
	stats *parserStats,
) (*gzipMemberReader, error) {
	r := &gzipMemberReader{
		ctx:        ctx,
		compressed: compressed,
		buffered:   bufio.NewReader(compressed),
		onMember:   onMember,
		stats:      stats,
	}
	if err := r.startMember(true); err != nil {
		return r, err
	}
	return r, nil
}

func (r *gzipMemberReader) logicalCompressedOffset() int64 {
	return r.compressed.total - int64(r.buffered.Buffered())
}

func (r *gzipMemberReader) startMember(initial bool) error {
	start := r.logicalCompressedOffset()
	fixed, peekErr := r.buffered.Peek(gzipHeaderBase)
	if peekErr != nil {
		if !errors.Is(peekErr, io.EOF) && !errors.Is(peekErr, bufio.ErrBufferFull) {
			return peekErr
		}
		if !initial && len(fixed) == 0 && errors.Is(peekErr, io.EOF) {
			return io.EOF
		}
	}
	fixed = bytes.Clone(fixed)

	var err error
	if r.zr == nil {
		r.zr, err = gzip.NewReader(r.buffered)
	} else {
		err = r.zr.Reset(r.buffered)
	}
	if err != nil {
		return err
	}
	r.zr.Multistream(false)

	// A successful Reset necessarily consumed a complete fixed header.
	fixed = fixed[:gzipHeaderBase]
	r.current = &parsedGZIPMember{
		Index:              r.nextIndex,
		CompressedOffset:   start,
		DecompressedOffset: r.decompressedTotal,
		Header: parsedGZIPHeader{
			Flags:      fixed[3],
			ModTime:    binary.LittleEndian.Uint32(fixed[4:8]),
			ExtraFlags: fixed[8],
			OS:         fixed[9],
			Name:       r.zr.Name,
			Comment:    r.zr.Comment,
			Extra:      bytes.Clone(r.zr.Extra),
		},
	}
	r.nextIndex++
	return nil
}

func (r *gzipMemberReader) finishMember(complete bool) error {
	member := r.current
	if member == nil {
		return nil
	}
	member.CompressedLength = r.logicalCompressedOffset() - member.CompressedOffset
	member.Complete = complete
	r.current = nil
	r.stats.GZIPMembers++
	if r.onMember != nil {
		if err := r.onMember(member); err != nil {
			return memberCallbackError{Err: err}
		}
	}
	return nil
}

func (r *gzipMemberReader) Read(p []byte) (int, error) {
	if r.pendingErr != nil {
		err := r.pendingErr
		r.pendingErr = nil
		return 0, err
	}
	if r.done {
		return 0, io.EOF
	}

	for {
		n, err := r.zr.Read(p)
		if n > 0 {
			r.current.DecompressedLength += int64(n)
			r.decompressedTotal += int64(n)
		}
		switch {
		case err == nil:
			return n, nil
		case errors.Is(err, io.EOF):
			if ctxErr := r.ctx.Err(); ctxErr != nil {
				return n, ctxErr
			}
			if callbackErr := r.finishMember(true); callbackErr != nil {
				return 0, callbackErr
			}
			startErr := r.startMember(false)
			if errors.Is(startErr, io.EOF) {
				r.done = true
				if n > 0 {
					return n, nil
				}
				return 0, io.EOF
			}
			if startErr != nil {
				if n > 0 {
					r.pendingErr = startErr
					return n, nil
				}
				return 0, startErr
			}
			if n > 0 {
				return n, nil
			}
			// The completed member was empty. Continue with the next one.
		default:
			if ctxErr := r.ctx.Err(); ctxErr != nil {
				return n, ctxErr
			}
			if callbackErr := r.finishMember(false); callbackErr != nil {
				return 0, callbackErr
			}
			if n > 0 {
				r.pendingErr = err
				return n, nil
			}
			return 0, err
		}
	}
}

func (r *gzipMemberReader) Close() error {
	if r.zr == nil {
		return nil
	}
	return r.zr.Close()
}

func (r *gzipMemberReader) takePendingError() error {
	err := r.pendingErr
	r.pendingErr = nil
	return err
}

func isMemberCallbackError(err error) bool {
	var callbackErr memberCallbackError
	return errors.As(err, &callbackErr)
}

// parseGZIPDLS streams all gzip members and DLS pages from src. Structural
// failures are emitted through OnIssue and are not returned as errors; returned
// errors are reserved for context cancellation or callback rejection.
func parseGZIPDLS(ctx context.Context, src io.Reader, callbacks parserCallbacks) (parserStats, error) {
	var stats parserStats
	if err := ctx.Err(); err != nil {
		return stats, err
	}

	compressed := newEvidenceReader(contextReader{ctx: ctx, r: src})
	members, err := newGZIPMemberReader(ctx, compressed, callbacks.OnMember, &stats)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return stats, ctxErr
		}
		issue := newParseIssue("malformed_record", "gzip_header", err.Error(), 0, 0, nil)
		compressed.issueEvidence(&issue)
		if emitErr := emitParseIssue(callbacks, &stats, issue); emitErr != nil {
			return stats, emitErr
		}
		return stats, nil
	}
	defer func() {
		_ = members.Close()
	}()

	var decompressedOffset int64
	for pageIndex := 0; ; pageIndex++ {
		nextOffset, stop, err := processDLSPage(
			ctx,
			members,
			compressed,
			callbacks,
			&stats,
			pageIndex,
			decompressedOffset,
		)
		if err != nil {
			return stats, err
		}
		if stop {
			return stats, nil
		}
		decompressedOffset = nextOffset
	}
}

func processDLSPage(
	ctx context.Context,
	members *gzipMemberReader,
	compressed *evidenceReader,
	callbacks parserCallbacks,
	stats *parserStats,
	pageIndex int,
	decompressedOffset int64,
) (nextOffset int64, stop bool, retErr error) {
	if err := ctx.Err(); err != nil {
		return decompressedOffset, false, err
	}

	var header [dlsHeaderSize]byte
	n, readErr := io.ReadFull(contextReader{ctx: ctx, r: members}, header[:])
	stats.DecompressedBytes += int64(n)
	if isMemberCallbackError(readErr) {
		return decompressedOffset, false, readErr
	}
	if n == 0 && errors.Is(readErr, io.EOF) {
		return decompressedOffset, true, nil
	}
	if readErr != nil {
		if err := ctx.Err(); err != nil {
			return decompressedOffset, false, err
		}
		issue := newParseIssue("malformed_record", "dls_header", readErr.Error(), pageIndex, decompressedOffset, header[:n])
		if n == 0 {
			issue.Stage = "gzip_stream"
			compressed.issueEvidence(&issue)
		}
		if err := emitParseIssue(callbacks, stats, issue); err != nil {
			return decompressedOffset, false, err
		}
		return decompressedOffset, true, nil
	}

	magic := string(header[:4])
	version := parseDLSVersion(magic)
	declaredSize := binary.LittleEndian.Uint32(header[8:12])
	page := parsedPage{
		Index:              pageIndex,
		Version:            version,
		Magic:              magic,
		UnknownHeaderValue: binary.LittleEndian.Uint32(header[4:8]),
		DeclaredSize:       declaredSize,
		AvailableSize:      dlsHeaderSize,
		DecompressedOffset: decompressedOffset,
	}

	if declaredSize < dlsHeaderSize {
		if err := handleUndersizedPage(callbacks, stats, &page, header[:]); err != nil {
			return decompressedOffset, false, err
		}
		err := drainGZIPMembers(
			ctx,
			members,
			compressed,
			callbacks,
			stats,
			pageIndex,
			decompressedOffset+dlsHeaderSize,
		)
		return decompressedOffset, true, err
	}

	payloadSize := int64(declaredSize) - dlsHeaderSize
	if declaredSize > fseventsPageLimit {
		stop, err := handleOversizedPage(ctx, callbacks, stats, members, &page, header[:])
		if err != nil || stop {
			return decompressedOffset, stop, err
		}
		return decompressedOffset + int64(declaredSize), false, nil
	}

	payload := make([]byte, int(payloadSize))
	n, readErr = io.ReadFull(contextReader{ctx: ctx, r: members}, payload)
	payload = payload[:n]
	stats.DecompressedBytes += int64(n)
	page.AvailableSize += n
	page.Complete = readErr == nil
	if isMemberCallbackError(readErr) {
		return decompressedOffset, false, readErr
	}
	if err := ctx.Err(); err != nil {
		return decompressedOffset, false, err
	}

	if version == dlsVersionUnknown {
		if err := emitUnknownPage(callbacks, stats, &page, header[:], payload, readErr); err != nil {
			return decompressedOffset, false, err
		}
		// An unsupported magic is reported once above; don't also report
		// its truncated read as a separate malformed_record below.
		if readErr != nil {
			if err := ctx.Err(); err != nil {
				return decompressedOffset, false, err
			}
			return decompressedOffset, true, nil
		}
		return decompressedOffset + int64(declaredSize), false, nil
	}

	events, malformed, tailOffset, err := parseDLSPayload(ctx, payload, readErr != nil, &page, callbacks, stats)
	if err != nil {
		return decompressedOffset, false, err
	}
	page.Events = events
	page.Malformed = malformed
	if err := ctx.Err(); err != nil {
		return decompressedOffset, false, err
	}
	if err := emitPage(callbacks, &page); err != nil {
		return decompressedOffset, false, err
	}
	stats.Pages++

	if readErr != nil {
		if err := ctx.Err(); err != nil {
			return decompressedOffset, false, err
		}
		// Anchor the raw evidence at the suppressed incomplete record, not
		// at the page start, so a large page's preview isn't spent on
		// bytes already emitted as complete events.
		raw, rawOffset := payload, decompressedOffset+dlsHeaderSize
		if tailOffset >= 0 {
			raw, rawOffset = payload[tailOffset:], rawOffset+int64(tailOffset)
		}
		issue := newParseIssue("malformed_record", "page_payload",
			fmt.Sprintf("page payload ended after %d of %d bytes: %v", n, payloadSize, readErr),
			pageIndex, rawOffset, raw)
		if err := emitParseIssue(callbacks, stats, issue); err != nil {
			return decompressedOffset, false, err
		}
		return decompressedOffset, true, nil
	}

	return decompressedOffset + int64(declaredSize), false, nil
}

// drainGZIPMembers completes member enumeration after a terminal DLS
// structural error. It does not attempt to interpret the remaining bytes as
// pages.
func drainGZIPMembers(
	ctx context.Context,
	members *gzipMemberReader,
	compressed *evidenceReader,
	callbacks parserCallbacks,
	stats *parserStats,
	pageIndex int,
	unparsedOffset int64,
) error {
	unparsed := newEvidenceReader(members)
	n, err := io.Copy(io.Discard, unparsed)
	stats.DecompressedBytes += n
	if isMemberCallbackError(err) {
		return err
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	if unparsed.total > 0 {
		issue := newParseIssue(
			"malformed_record",
			"unparsed_tail",
			"DLS interpretation stopped after an undersized page header; remaining decompressed bytes were not parsed",
			pageIndex,
			unparsedOffset,
			nil,
		)
		unparsed.issueEvidence(&issue)
		if emitErr := emitParseIssue(callbacks, stats, issue); emitErr != nil {
			return emitErr
		}
	}
	if err == nil {
		return nil
	}
	issue := newParseIssue("malformed_record", "gzip_stream", err.Error(), pageIndex, unparsedOffset+n, nil)
	compressed.issueEvidence(&issue)
	if emitErr := emitParseIssue(callbacks, stats, issue); emitErr != nil {
		return emitErr
	}
	return nil
}

// emitUnknownPage preserves the whole captured page, including its header.
func emitUnknownPage(callbacks parserCallbacks, stats *parserStats, page *parsedPage, header, payload []byte, readErr error) error {
	if err := emitPage(callbacks, page); err != nil {
		return err
	}
	stats.Pages++
	message := fmt.Sprintf("unsupported DLS page magic %q", page.Magic)
	if readErr != nil {
		message += fmt.Sprintf("; payload also ended after %d of %d bytes: %v", len(payload), int64(page.DeclaredSize)-dlsHeaderSize, readErr)
	}
	// raw owns a fresh buffer; no additional defensive clone is needed.
	return emitParseIssue(callbacks, stats, parseIssue{
		RecordKind:         "unsupported_page",
		Stage:              "page_magic",
		Message:            message,
		PageIndex:          page.Index,
		DecompressedOffset: page.DecompressedOffset,
		Raw:                append(bytes.Clone(header), payload...),
	})
}

// handleUndersizedPage emits the page and its page_size diagnostic when the
// declared size doesn't even cover the DLS header. Parsing cannot recover
// past this point, so the caller always stops right after this returns.
func handleUndersizedPage(callbacks parserCallbacks, stats *parserStats, page *parsedPage, header []byte) error {
	if err := emitPage(callbacks, page); err != nil {
		return err
	}
	if err := emitParseIssue(callbacks, stats, newParseIssue("malformed_record", "page_size",
		fmt.Sprintf("declared page size %d is smaller than %d-byte header", page.DeclaredSize, dlsHeaderSize),
		page.Index, page.DecompressedOffset, header)); err != nil {
		return err
	}
	stats.Pages++
	return nil
}

// handleOversizedPage drains and hashes a page above the safety limit
// without buffering it whole. stop tells the caller whether to keep reading
// (a clean, bounded skip) or halt (a genuine drain failure).
func handleOversizedPage(
	ctx context.Context,
	callbacks parserCallbacks,
	stats *parserStats,
	zr io.Reader,
	page *parsedPage,
	header []byte,
) (stop bool, retErr error) {
	payloadSize := int64(page.DeclaredSize) - dlsHeaderSize
	evidence, consumeErr := consumeRawEvidence(ctx, zr, payloadSize, header)
	if consumeErr == nil {
		if pending, ok := zr.(interface{ takePendingError() error }); ok {
			consumeErr = pending.takePendingError()
		}
	}
	payloadRead := evidence.totalLength - dlsHeaderSize
	stats.DecompressedBytes += payloadRead
	if isMemberCallbackError(consumeErr) {
		return true, consumeErr
	}
	if err := ctx.Err(); err != nil {
		return true, err
	}
	page.AvailableSize += int(payloadRead)
	page.Complete = payloadRead == payloadSize
	if err := emitPage(callbacks, page); err != nil {
		return true, err
	}
	stats.Pages++
	message := fmt.Sprintf("declared page size %d exceeds %d-byte safety limit", page.DeclaredSize, fseventsPageLimit)
	if consumeErr != nil {
		message += ": " + consumeErr.Error()
	}
	issue := parseIssue{
		RecordKind:         "unsupported_page",
		Stage:              "page_size",
		Message:            message,
		PageIndex:          page.Index,
		DecompressedOffset: page.DecompressedOffset,
		Raw:                evidence.preview,
		RawTotalLength:     evidence.totalLength,
		RawSHA256:          evidence.sha256,
		RawTruncated:       evidence.totalLength > int64(len(evidence.preview)),
	}
	if err := emitParseIssue(callbacks, stats, issue); err != nil {
		return true, err
	}
	if consumeErr != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return true, ctxErr
		}
		return true, nil
	}
	return false, nil
}

// parseDLSPayload walks payload for complete records. truncated means the
// caller's own read already failed partway through, so a trailing incomplete
// record is counted as malformed but not double-reported as its own issue;
// tailOffset then gives the caller that record's start within payload (-1 if
// none was found), so the caller's own issue can anchor there instead of at
// payload's absolute start.
func parseDLSPayload(
	ctx context.Context,
	payload []byte,
	truncated bool,
	page *parsedPage,
	callbacks parserCallbacks,
	stats *parserStats,
) (events, malformed, tailOffset int, retErr error) {
	tailOffset = -1
	suffixSize := fixedSuffixSize(page.Version)
	for pos := 0; pos < len(payload); {
		if err := ctx.Err(); err != nil {
			return events, malformed, tailOffset, err
		}
		recordStart := pos
		nul := bytes.IndexByte(payload[pos:], 0)
		if nul < 0 {
			if truncated {
				return events, malformed + 1, recordStart, nil
			}
			if err := emitParseIssue(callbacks, stats, newParseIssue("malformed_record", "record_path",
				"record path has no NUL terminator before page end",
				page.Index, page.DecompressedOffset+dlsHeaderSize+int64(recordStart), payload[recordStart:])); err != nil {
				return events, malformed, tailOffset, err
			}
			return events, malformed + 1, tailOffset, nil
		}

		pathBytes := payload[pos : pos+nul]
		pos += nul + 1
		if len(payload)-pos < suffixSize {
			if truncated {
				return events, malformed + 1, recordStart, nil
			}
			if err := emitParseIssue(callbacks, stats, newParseIssue("malformed_record", "record_suffix",
				fmt.Sprintf("DLS%d record has %d of %d fixed suffix bytes", page.Version, len(payload)-pos, suffixSize),
				page.Index, page.DecompressedOffset+dlsHeaderSize+int64(recordStart), payload[recordStart:])); err != nil {
				return events, malformed, tailOffset, err
			}
			return events, malformed + 1, tailOffset, nil
		}

		suffix := payload[pos : pos+suffixSize]
		pos += suffixSize
		event := parsedEvent{
			PageIndex:          page.Index,
			DLSVersion:         page.Version,
			DecompressedOffset: page.DecompressedOffset + dlsHeaderSize + int64(recordStart),
			RecordLength:       pos - recordStart,
			Path:               string(pathBytes),
			PathValidUTF8:      utf8.Valid(pathBytes),
			EventID:            binary.LittleEndian.Uint64(suffix[0:8]),
			Flags:              binary.LittleEndian.Uint32(suffix[8:12]),
		}
		if !event.PathValidUTF8 {
			event.PathRaw = bytes.Clone(pathBytes)
		}
		if page.Version >= dlsVersion2 {
			node := int64(binary.LittleEndian.Uint64(suffix[12:20]))
			event.NodeID = &node
		}
		if page.Version == dlsVersion3 {
			unsigned := binary.LittleEndian.Uint32(suffix[20:24])
			event.DLS3Trailing = &unsigned
		}

		if callbacks.OnEvent != nil {
			if err := callbacks.OnEvent(&event); err != nil {
				return events, malformed, tailOffset, err
			}
		}
		events++
		stats.Events++
	}
	return events, malformed, tailOffset, nil
}

func parseDLSVersion(magic string) dlsVersion {
	switch magic {
	case "1SLD":
		return dlsVersion1
	case "2SLD":
		return dlsVersion2
	case "3SLD":
		return dlsVersion3
	default:
		return dlsVersionUnknown
	}
}

func fixedSuffixSize(version dlsVersion) int {
	// Every suffix starts with event ID (8 bytes) and flags (4 bytes).
	// DLS2 adds node ID (8 bytes); DLS3 adds one trailing uint32.
	switch version {
	case dlsVersion1:
		return 12
	case dlsVersion2:
		return 20
	case dlsVersion3:
		return 24
	default:
		return 0
	}
}

func emitPage(callbacks parserCallbacks, page *parsedPage) error {
	if callbacks.OnPage == nil {
		return nil
	}
	return callbacks.OnPage(page)
}

// newParseIssue builds a parseIssue from a message plus its raw bytes, cloning raw
// so callers can reuse their buffer. Callers with pre-bounded evidence build
// a parseIssue directly instead.
func newParseIssue(recordKind, stage, message string, pageIndex int, decompressedOffset int64, raw []byte) parseIssue {
	return parseIssue{
		RecordKind:         recordKind,
		Stage:              stage,
		Message:            message,
		PageIndex:          pageIndex,
		DecompressedOffset: decompressedOffset,
		Raw:                bytes.Clone(raw),
	}
}

func emitParseIssue(callbacks parserCallbacks, stats *parserStats, issue parseIssue) error {
	switch issue.RecordKind {
	case "unsupported_page":
		stats.Unsupported++
	default:
		stats.Malformed++
	}
	if issue.RawTotalLength == 0 {
		issue.RawTotalLength = int64(len(issue.Raw))
	}
	if issue.RawSHA256 == "" && len(issue.Raw) > 0 {
		sum := sha256.Sum256(issue.Raw)
		issue.RawSHA256 = hex.EncodeToString(sum[:])
	}
	if len(issue.Raw) > fseventsPreviewLimit {
		issue.Raw = bytes.Clone(issue.Raw[:fseventsPreviewLimit])
		issue.RawTruncated = true
	}
	if callbacks.OnIssue == nil {
		return nil
	}
	return callbacks.OnIssue(issue)
}

// fseventsRawEvidence describes a fully hashed value with a bounded raw prefix.
type fseventsRawEvidence struct {
	preview     []byte
	totalLength int64
	sha256      string
}

// consumeRawEvidence drains want bytes from r, seeding the hash and preview
// with prefix (the already-read page header). Returns partial evidence on
// every exit path, including cancellation and I/O errors.
func consumeRawEvidence(ctx context.Context, r io.Reader, want int64, prefix []byte) (out fseventsRawEvidence, retErr error) {
	h := sha256.New()
	defer func() { out.sha256 = hex.EncodeToString(h.Sum(nil)) }()
	_, _ = h.Write(prefix)
	remaining := want
	buf := make([]byte, consumeBufferSize)
	out = fseventsRawEvidence{
		preview:     bytes.Clone(prefix),
		totalLength: int64(len(prefix)),
	}
	for remaining > 0 {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		readSize := int64(len(buf))
		if remaining < readSize {
			readSize = remaining
		}
		n, err := r.Read(buf[:readSize])
		if n > 0 {
			_, _ = h.Write(buf[:n])
			if len(out.preview) < fseventsPreviewLimit {
				take := n
				if take > fseventsPreviewLimit-len(out.preview) {
					take = fseventsPreviewLimit - len(out.preview)
				}
				out.preview = append(out.preview, buf[:take]...)
			}
			out.totalLength += int64(n)
			remaining -= int64(n)
		}
		if err != nil {
			if remaining == 0 && errors.Is(err, io.EOF) {
				return out, nil
			}
			return out, err
		}
		if n == 0 {
			return out, io.ErrNoProgress
		}
	}
	return out, nil
}
