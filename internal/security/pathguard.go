package security

import (
	"bufio"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	// MaxLineBytes caps single-line JSONL/log reads to avoid OOM from malicious log bombs.
	MaxLineBytes = 512 * 1024
	// MaxBodyBytes caps stored event body text sent to the ring buffer and UI.
	MaxBodyBytes = 32 * 1024
	// InitialTailBytes limits initial read offset when opening large historical logs.
	InitialTailBytes = 256 * 1024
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

// ReadLinesFrom reads complete newline-terminated lines from offset without exceeding MaxLineBytes.
// It returns the parsed lines, the updated safe byte offset (before any partial trailing line),
// and whether the file shrank/rotated (calling code can reset to 0).
func ReadLinesFrom(path string, offset int64, initialTail int64) (lines []string, newOffset int64, rotated bool, err error) {
	f, info, err := OpenReadOnly(path)
	if err != nil {
		return nil, offset, false, err
	}
	defer f.Close()

	size := info.Size()
	if offset > size {
		// File was truncated or rotated.
		offset = 0
		rotated = true
	}
	skipFirstPartial := false
	if offset == 0 && initialTail > 0 && size > initialTail {
		offset = size - initialTail
		skipFirstPartial = true
	}
	if size == offset {
		return nil, offset, rotated, nil
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return nil, offset, rotated, err
	}

	reader := bufio.NewReaderSize(f, 64*1024)
	curOffset := offset
	for {
		raw, truncated, readErr := readBoundedLine(reader, MaxLineBytes)
		if len(raw) > 0 {
			hasNewline := raw[len(raw)-1] == '\n'
			if !hasNewline && readErr == io.EOF && !truncated {
				// Incomplete line still being written; leave curOffset before it.
				break
			}
			curOffset += int64(len(raw))
			if skipFirstPartial {
				skipFirstPartial = false
				continue
			}
			trimmed := strings.TrimRight(string(raw), "\r\n")
			if trimmed != "" {
				lines = append(lines, trimmed)
			}
		}
		if readErr != nil {
			if readErr == io.EOF {
				break
			}
			return lines, curOffset, rotated, readErr
		}
	}
	return lines, curOffset, rotated, nil
}

func readBoundedLine(r *bufio.Reader, limit int) (data []byte, truncated bool, err error) {
	var buf bytes.Buffer
	for {
		frag, isPrefix, readErr := r.ReadLine()
		if len(frag) > 0 {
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
		if !isPrefix {
			if readErr == nil {
				buf.WriteByte('\n')
			}
			return buf.Bytes(), truncated, readErr
		}
		if readErr != nil {
			return buf.Bytes(), truncated, readErr
		}
	}
}

// CapBody truncates overly large event bodies cleanly at UTF-8-friendly boundaries.
func CapBody(s string, maxBytes int) (string, bool) {
	if len(s) <= maxBytes {
		return s, false
	}
	cut := s[:maxBytes]
	// Avoid splitting a multi-byte UTF-8 rune at the boundary.
	for len(cut) > 0 && (cut[len(cut)-1]&0xC0) == 0x80 {
		cut = cut[:len(cut)-1]
	}
	return cut + "\n… [truncated by AgentStalker memory cap]", true
}
