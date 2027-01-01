package redact

import (
	"io"
	"unicode/utf8"
)

// Sparse trie with sibling lists. Only the root needs a dense transition table.
type node struct {
	child, sibling, fail int32
	symbol               byte
	longest              int32
	bounded              int32
	hasShort             bool
}
type Matcher struct {
	nodes []node
	root  [256]int32
	max   int
}

func (m *Matcher) edge(i int32, b byte) int32 {
	if i == 0 {
		return m.root[b]
	}
	for p := m.nodes[i].child; p != 0; p = m.nodes[p].sibling {
		if m.nodes[p].symbol == b {
			return p
		}
	}
	return 0
}
func (m *Matcher) step(i int32, b byte) int32 {
	for i != 0 {
		if p := m.edge(i, b); p != 0 {
			return p
		}
		i = m.nodes[i].fail
	}
	return m.root[b]
}
func (m *Matcher) insert(s string, short bool) {
	if s == "" {
		return
	}
	m.max = max(m.max, len(s))
	var i int32
	for j := 0; j < len(s); j++ {
		b := s[j]
		p := m.edge(i, b)
		if p == 0 {
			p = int32(len(m.nodes))
			m.nodes = append(m.nodes, node{symbol: b, sibling: m.nodes[i].child})
			m.nodes[i].child = p
			if i == 0 {
				m.root[b] = p
			}
		}
		i = p
	}
	if short {
		m.nodes[i].hasShort = true
		m.nodes[i].bounded = int32(len(s))
	} else {
		m.nodes[i].longest = int32(len(s))
	}
}

// New builds an immutable automaton shared by independent output streams.
func New(values ...[]byte) *Matcher {
	m := &Matcher{nodes: make([]node, 1), max: 1}
	for _, v := range values {
		short := utf8.RuneCount(v) < 4
		patterns(v, func(s string) { m.insert(s, short) })
	}
	q := []int32{0}
	for len(q) > 0 {
		i := q[0]
		q = q[1:]
		for p := m.nodes[i].child; p != 0; p = m.nodes[p].sibling {
			n := &m.nodes[p]
			if i != 0 {
				n.fail = m.step(m.nodes[i].fail, n.symbol)
				n.hasShort = n.hasShort || m.nodes[n.fail].hasShort
				n.longest = max(n.longest, m.nodes[n.fail].longest)
			}
			q = append(q, p)
		}
	}
	return m
}

// Writer retains maxPatternLen-1 bytes between calls, plus a few bytes of
// context for Unicode word boundaries. Close flushes the final partial window.
func (m *Matcher) Writer(dst io.Writer) *Writer { return &Writer{m: m, dst: dst} }
