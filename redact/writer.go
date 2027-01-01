package redact

import (
	"bytes"
	"io"
	"unicode"
	"unicode/utf8"
)

const Mask = "[REDACTED]"

type span struct{ start, end int }
type Writer struct {
	output  bytes.Buffer
	m       *Matcher
	dst     io.Writer
	buf     []byte
	spans   []span
	state   int32
	scanned int
	// prefix contains raw context that was emitted on a previous write.
	prefix int
	closed bool
	err    error
}

func word(r rune) bool {
	return r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsMark(r)
}
func (w *Writer) mark(start, end int) {
	// End offsets are monotonic. A longer enclosing match absorbs shorter
	// suffixes and prefixes. Coalesce partial overlaps to avoid exposing tails.
	for len(w.spans) > 0 {
		last := w.spans[len(w.spans)-1]
		if last.end <= start {
			break
		}
		start = min(start, last.start)
		w.spans = w.spans[:len(w.spans)-1]
	}
	w.spans = append(w.spans, span{start, end})
}
func (w *Writer) scan(final bool) {
	m := w.m
	for w.scanned < len(w.buf) {
		i := w.scanned
		b := w.buf[i]
		state := m.step(w.state, b)
		n := m.nodes[state]
		end := i + 1
		length := int(n.longest)
		// Short credentials need right-hand lookahead. A shorter suffix may
		// still qualify if the longest one lacks a left word boundary.
		for p := state; p != 0 && m.nodes[p].hasShort; p = m.nodes[p].fail {
			l := int(m.nodes[p].bounded)
			if l <= length {
				continue
			}
			left, _ := utf8.DecodeLastRune(w.buf[:end-l])
			if word(left) {
				continue
			}
			if !final && !utf8.FullRune(w.buf[end:]) {
				return
			}
			right, _ := utf8.DecodeRune(w.buf[end:])
			if !word(right) {
				length = l
				break
			}
		}
		if length > 0 {
			w.mark(end-length, end)
		}
		w.state = state
		w.scanned = end
	}
}
func (w *Writer) flush(final bool) error {
	w.scan(final)
	cut := w.scanned - w.m.max + 1
	if final {
		cut = len(w.buf)
	}
	if cut <= w.prefix {
		return nil
	}
	// Keep an overlapping span as a continuation if part of it must be
	// consumed now. The negative start suppresses duplicate masks.
	output := &w.output
	output.Reset()
	pos := w.prefix
	used := 0
	for _, s := range w.spans {
		if s.start >= cut {
			break
		}
		if s.start >= pos {
			output.Write(w.buf[pos:s.start])
			output.WriteString(Mask)
		}
		pos = min(s.end, cut)
		if s.end > cut {
			break
		}
		used++
	}
	output.Write(w.buf[pos:cut])
	if _, err := output.WriteTo(w.dst); err != nil {
		return err
	}
	drop := max(0, cut-utf8.UTFMax)
	w.prefix = cut - drop
	w.scanned -= drop
	w.buf = w.buf[:copy(w.buf, w.buf[drop:])]
	w.spans = w.spans[:copy(w.spans, w.spans[used:])]
	for i := range w.spans {
		w.spans[i].start -= drop
		w.spans[i].end -= drop
	}
	return nil
}
func (w *Writer) Write(p []byte) (int, error) {
	if w.closed {
		return 0, io.ErrClosedPipe
	}
	if w.err != nil {
		return 0, w.err
	}
	total := 0
	for len(p) > 0 {
		n := min(len(p), 32<<10)
		w.buf = append(w.buf, p[:n]...)
		p = p[n:]
		total += n
		if w.err = w.flush(false); w.err != nil {
			return total, w.err
		}
	}
	return total, nil
}
func (w *Writer) Close() error {
	if !w.closed && w.err == nil {
		w.err = w.flush(true)
	}
	w.closed = true
	clear(w.buf)
	w.buf = nil
	return w.err
}
