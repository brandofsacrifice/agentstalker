package security

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadNumberedLinesFromNormalAndBlankLines(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "sample.log")
	content := "line one\n\nline three\nline four\npartial"
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	lines, off, lastLine, rot, err := ReadNumberedLinesFrom(p, 0, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if rot {
		t.Fatalf("unexpected rotation flag")
	}
	if len(lines) != 3 {
		t.Fatalf("expected 3 non-empty complete lines, got %d: %+v", len(lines), lines)
	}
	if lines[0].Line != 1 || lines[0].Text != "line one" {
		t.Fatalf("unexpected line[0]: %+v", lines[0])
	}
	if lines[1].Line != 3 || lines[1].Text != "line three" {
		t.Fatalf("unexpected line[1]: %+v", lines[1])
	}
	if lines[2].Line != 4 || lines[2].Text != "line four" {
		t.Fatalf("unexpected line[2]: %+v", lines[2])
	}
	if lastLine != 4 {
		t.Fatalf("expected lastLine=4, got %d", lastLine)
	}

	// Complete partial line and append a 6th line.
	f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(" done\nline six\n"); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	_ = f.Close()

	more, off2, lastLine2, rot2, err := ReadNumberedLinesFrom(p, off, lastLine, 0)
	if err != nil {
		t.Fatal(err)
	}
	if rot2 {
		t.Fatalf("unexpected rotation on append")
	}
	if len(more) != 2 || more[0].Line != 5 || more[0].Text != "partial done" || more[1].Line != 6 || more[1].Text != "line six" {
		t.Fatalf("unexpected appended lines: %+v (off=%d lastLine=%d)", more, off2, lastLine2)
	}
	if lastLine2 != 6 {
		t.Fatalf("expected lastLine2=6, got %d", lastLine2)
	}
}

func TestReadNumberedLinesFromRotationAndInitialTail(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "tail.log")
	content := "alpha\nbeta\ngamma\ndelta\nepsilon\n"
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	// Tail the last 16 bytes -> skips partial line, emits accurate 1-based numbers for remaining lines.
	lines, off, lastLine, rot, err := ReadNumberedLinesFrom(p, 0, 0, 16)
	if err != nil {
		t.Fatal(err)
	}
	if rot {
		t.Fatalf("unexpected rotation")
	}
	if len(lines) != 2 {
		t.Fatalf("expected 2 tailed lines (delta, epsilon), got %+v", lines)
	}
	if lines[0].Line != 4 || lines[0].Text != "delta" {
		t.Fatalf("expected line 4 delta, got %+v", lines[0])
	}
	if lines[1].Line != 5 || lines[1].Text != "epsilon" {
		t.Fatalf("expected line 5 epsilon, got %+v", lines[1])
	}
	if lastLine != 5 {
		t.Fatalf("expected lastLine=5, got %d", lastLine)
	}

	// Simulate file truncation/rotation.
	if err := os.WriteFile(p, []byte("fresh1\nfresh2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rotLines, _, rotLast, rotated, err := ReadNumberedLinesFrom(p, off, lastLine, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !rotated {
		t.Fatalf("expected rotated=true after shrink")
	}
	if len(rotLines) != 2 || rotLines[0].Line != 1 || rotLines[1].Line != 2 || rotLast != 2 {
		t.Fatalf("unexpected rotated lines: %+v last=%d", rotLines, rotLast)
	}
}

func TestReadNumberedLinesFromOverMaxLineBytes(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "long.log")
	longLine := strings.Repeat("a", MaxLineBytes+8192)
	content := longLine + "\nafter-long-line\n"
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	lines, off, lastLine, rot, err := ReadNumberedLinesFrom(p, 0, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if rot {
		t.Fatalf("unexpected rotation")
	}
	if off != int64(len(content)) {
		t.Fatalf("expected offset=%d (exact EOF), got %d", len(content), off)
	}
	if len(lines) != 2 || lines[1].Line != 2 || lines[1].Text != "after-long-line" || lastLine != 2 {
		t.Fatalf("expected line 2 'after-long-line' with lastLine=2, got %d lines (lastLine=%d, line1=%+v)", len(lines), lastLine, lines[len(lines)-1])
	}

	// Second read from returned offset must return 0 lines (no offset drift / replay).
	more, off2, lastLine2, _, err := ReadNumberedLinesFrom(p, off, lastLine, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(more) != 0 || off2 != off || lastLine2 != lastLine {
		t.Fatalf("expected 0 lines on second read, got %d (off2=%d lastLine2=%d)", len(more), off2, lastLine2)
	}
}
