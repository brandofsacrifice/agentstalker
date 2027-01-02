package security

import (
	"bufio"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

const (
	// MaxLineBytes caps single-line JSONL/log reads to avoid OOM from malicious log bombs.
	MaxLineBytes = 512 * 1024
	// MaxBodyBytes caps stored event body text sent to the ring buffer and UI.
	MaxBodyBytes = 32 * 1024
	// InitialTailBytes limits initial read offset when opening large historical logs.
	InitialTailBytes = 256 * 1024
	// LateTailBytes bounds the first read of a log that appears after startup (e.g. a resumed old
	// session), so its full history is not replayed into the ring buffer as live activity.
	LateTailBytes = 4 * 1024 * 1024
)

// OpenReadOnly opens a local file strictly read-only after cleaning its path.
func OpenReadOnly(path string) (*os.File, os.FileInfo, error) {
	cleaned := filepath.Clean(path)
	f, err := os.OpenFile(cleaned, os.O_RDONLY, 0)
	if err != nil {
		return nil, nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	return f, info, nil
}

// NumberedLine pairs a single line of text with its 1-based line number in the source file.
type NumberedLine struct {
	Line int
	Text string
}

// ReadLinesFrom reads complete newline-terminated lines from offset without exceeding MaxLineBytes.
// It returns the parsed lines, the updated safe byte offset (before any partial trailing line),
// and whether the file shrank/rotated (calling code can reset to 0).
func ReadLinesFrom(path string, offset int64, initialTail int64) (lines []string, newOffset int64, rotated bool, err error) {
	numbered, newOff, _, rot, rErr := ReadNumberedLinesFrom(path, offset, 0, initialTail)
	if len(numbered) > 0 {
		lines = make([]string, len(numbered))
		for i, nl := range numbered {
			lines[i] = nl.Text
		}
	}
	return lines, newOff, rot, rErr
}

// ReadNumberedLinesFrom reads complete newline-terminated lines from offset while tracking
// accurate 1-based line numbers (even across initialTail mid-file seeks and blank lines).
func ReadNumberedLinesFrom(path string, offset int64, lastLine int, initialTail int64) (lines []NumberedLine, newOffset int64, newLastLine int, rotated bool, err error) {
	f, info, err := OpenReadOnly(path)
	if err != nil {
		return nil, offset, lastLine, false, err
	}
	defer f.Close()

	size := info.Size()
	if offset > size {
		// File was truncated or rotated.
		offset = 0
		lastLine = 0
		rotated = true
	}
	skipFirstPartial := false
	if offset == 0 && initialTail > 0 && size > initialTail {
		startOff := size - initialTail
		nlCount, cErr := countNewlinesUpTo(f, startOff)
		if cErr != nil {
			return nil, offset, lastLine, rotated, cErr
		}
		lastLine = nlCount
		offset = startOff
		skipFirstPartial = true
	}
	if size == offset {
		return nil, offset, lastLine, rotated, nil
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return nil, offset, lastLine, rotated, err
	}

	reader := bufio.NewReaderSize(f, 64*1024)
	curOffset := offset
	curLine := lastLine
	for {
		raw, consumed, truncated, readErr := readBoundedLine(reader, MaxLineBytes)
		if consumed > 0 {
			hasNewline := len(raw) > 0 && raw[len(raw)-1] == '\n'
			if truncated && consumed > int64(len(raw)) {
				// Even if truncated, check whether the last drained byte completed a line.
				hasNewline = readErr == nil
			}
			if !hasNewline && readErr == io.EOF && !truncated {
				// Incomplete line still being written; leave curOffset and curLine before it.
				break
			}
			curOffset += consumed
			if hasNewline {
				curLine++
			}
			if skipFirstPartial {
				skipFirstPartial = false
				continue
			}
			trimmed := strings.TrimRight(string(raw), "\r\n")
			if trimmed != "" {
				lineNo := curLine
				if !hasNewline {
					lineNo = curLine + 1
				}
				lines = append(lines, NumberedLine{Line: lineNo, Text: trimmed})
			}
		}
		if readErr != nil {
			if readErr == io.EOF {
				break
			}
			return lines, curOffset, curLine, rotated, readErr
		}
	}
	return lines, curOffset, curLine, rotated, nil
}

func countNewlinesUpTo(f *os.File, limit int64) (int, error) {
	if limit <= 0 {
		return 0, nil
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return 0, err
	}
	buf := make([]byte, 64*1024)
	remaining := limit
	count := 0
	for remaining > 0 {
		chunk := int64(len(buf))
		if chunk > remaining {
			chunk = remaining
		}
		n, err := f.Read(buf[:chunk])
		if n > 0 {
			count += bytes.Count(buf[:n], []byte{'\n'})
			remaining -= int64(n)
		}
		if err != nil {
			if err == io.EOF {
				break
			}
			return count, err
		}
	}
	return count, nil
}

func readBoundedLine(r *bufio.Reader, limit int) (data []byte, consumed int64, truncated bool, err error) {
	var buf bytes.Buffer
	for {
		frag, readErr := r.ReadSlice('\n')
		if len(frag) > 0 {
			consumed += int64(len(frag))
			if buf.Len() < limit {
				remain := limit - buf.Len()
				if len(frag) > remain {
					buf.Write(frag[:remain])
					truncated = true
				} else {
					buf.Write(frag)
				}
			} else {
				truncated = true
			}
		}
		if readErr != bufio.ErrBufferFull {
			return buf.Bytes(), consumed, truncated, readErr
		}
	}
}

// ClipUTF8 returns at most max bytes of s without splitting a multi-byte rune.
func ClipUTF8(s string, max int) string {
	if len(s) <= max {
		return s
	}
	for max > 0 && !utf8.RuneStart(s[max]) {
		max--
	}
	return s[:max]
}

// CapBody truncates overly large event bodies cleanly at UTF-8-friendly boundaries.
func CapBody(s string, maxBytes int) (string, bool) {
	if len(s) <= maxBytes {
		return s, false
	}
	return ClipUTF8(s, maxBytes) + "\n… [truncated by NullIris memory cap]", true
}
