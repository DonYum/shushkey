package detect

import (
	"strings"
	"unicode/utf8"
)

// preprocessed holds the NFKC-normalized, zero-width-stripped text alongside
// exact bidirectional maps back to original UTF-8 byte and UTF-16 code-unit spans.
type preprocessed struct {
	raw            string
	norm           string
	normRunes      []rune
	origRunes      []rune
	origByteStart  []int
	origByteEnd    []int
	origUTF16Start []int
	origUTF16End   []int
	normByteToChar []int // len(norm)+1 -> rune index in normRunes
	normCharToByte []int // len(normRunes)+1 -> byte offset in norm
}

func preprocess(raw string, maxBytes int, zwSet map[rune]bool) preprocessed {
	limit := len(raw)
	if maxBytes > 0 && limit > maxBytes {
		limit = maxBytes
		// Walk back to a valid UTF-8 rune boundary.
		for limit > 0 && !utf8.RuneStart(raw[limit]) {
			limit--
		}
	}
	slice := raw[:limit]

	var b strings.Builder
	b.Grow(len(slice))

	estRunes := len(slice)
	normRunes := make([]rune, 0, estRunes)
	origRunes := make([]rune, 0, estRunes)
	origByteStart := make([]int, 0, estRunes)
	origByteEnd := make([]int, 0, estRunes)
	origUTF16Start := make([]int, 0, estRunes)
	origUTF16End := make([]int, 0, estRunes)
	normCharToByte := make([]int, 0, estRunes+1)

	utf16Pos := 0
	for bytePos := 0; bytePos < len(slice); {
		b0 := slice[bytePos]
		if b0 < 0x80 {
			r := rune(b0)
			bStart := bytePos
			bEnd := bytePos + 1
			uStart := utf16Pos
			uEnd := uStart + 1
			bytePos = bEnd
			utf16Pos = uEnd

			normCharToByte = append(normCharToByte, b.Len())
			b.WriteByte(b0)
			normRunes = append(normRunes, r)
			origRunes = append(origRunes, r)
			origByteStart = append(origByteStart, bStart)
			origByteEnd = append(origByteEnd, bEnd)
			origUTF16Start = append(origUTF16Start, uStart)
			origUTF16End = append(origUTF16End, uEnd)
			continue
		}

		r, size := utf8.DecodeRuneInString(slice[bytePos:])
		bStart := bytePos
		bEnd := bytePos + size
		uStart := utf16Pos
		uUnits := 1
		if r > 0xFFFF {
			uUnits = 2
		}
		uEnd := uStart + uUnits
		bytePos = bEnd
		utf16Pos = uEnd

		if zwSet[r] {
			continue
		}

		mapped := nfkcRune(r)
		for _, mr := range mapped {
			normCharToByte = append(normCharToByte, b.Len())
			b.WriteRune(mr)
			normRunes = append(normRunes, mr)
			origRunes = append(origRunes, r)
			origByteStart = append(origByteStart, bStart)
			origByteEnd = append(origByteEnd, bEnd)
			origUTF16Start = append(origUTF16Start, uStart)
			origUTF16End = append(origUTF16End, uEnd)
		}
	}

	norm := b.String()
	normCharToByte = append(normCharToByte, len(norm))

	normByteToChar := make([]int, len(norm)+1)
	charIdx := 0
	for i := 0; i < len(norm); {
		_, sz := utf8.DecodeRuneInString(norm[i:])
		for k := 0; k < sz; k++ {
			normByteToChar[i+k] = charIdx
		}
		i += sz
		charIdx++
	}
	normByteToChar[len(norm)] = charIdx

	return preprocessed{
		raw:            raw,
		norm:           norm,
		normRunes:      normRunes,
		origRunes:      origRunes,
		origByteStart:  origByteStart,
		origByteEnd:    origByteEnd,
		origUTF16Start: origUTF16Start,
		origUTF16End:   origUTF16End,
		normByteToChar: normByteToChar,
		normCharToByte: normCharToByte,
	}
}

func (p *preprocessed) sliceNormChars(cStart, cEnd int) string {
	return p.norm[p.normCharToByte[cStart]:p.normCharToByte[cEnd]]
}

func (p *preprocessed) mapToOriginal(cStart, cEnd int) (bStart, bEnd, uStart, uEnd int) {
	if cStart >= cEnd || cStart < 0 || cEnd > len(p.normRunes) {
		return 0, 0, 0, 0
	}
	return p.origByteStart[cStart], p.origByteEnd[cEnd-1], p.origUTF16Start[cStart], p.origUTF16End[cEnd-1]
}

// nfkcRune implements pure-stdlib full Unicode per-codepoint NFKC compatibility
// normalization using generated Unicode tables (nfkc_table.go), ensuring exact
// cross-language parity with ECMAScript String.prototype.normalize("NFKC").
func nfkcRune(r rune) string {
	if r < 0x80 {
		return string(r)
	}
	// Fast path for fullwidth ASCII variants (U+FF01..U+FF5E -> U+0021..U+007E).
	if r >= 0xFF01 && r <= 0xFF5E {
		return string(r - 0xFEE0)
	}
	if mapped, ok := nfkcSingleMap[r]; ok {
		return mapped
	}
	// Binary search contiguous single-rune NFKC ranges.
	lo, hi := 0, len(nfkcRanges)-1
	for lo <= hi {
		mid := (lo + hi) >> 1
		rg := nfkcRanges[mid]
		if r < rg.start {
			hi = mid - 1
		} else if r > rg.end {
			lo = mid + 1
		} else {
			return string(rg.base + (r - rg.start))
		}
	}
	return string(r)
}

func isCJKChar(r rune) bool {
	return (r >= 0x4E00 && r <= 0x9FFF) || // CJK Unified Ideographs
		(r >= 0x3400 && r <= 0x4DBF) || // CJK Extension A
		(r >= 0xF900 && r <= 0xFAFF) || // CJK Compatibility Ideographs
		(r >= 0x3040 && r <= 0x30FF) || // Hiragana & Katakana
		(r >= 0xAC00 && r <= 0xD7AF) // Hangul Syllables
}

// isCJKProsePunctuation checks the ORIGINAL (pre-NFKC) rune so fullwidth CJK
// punctuation such as `，` / `（` / `）` / `。` / `、` / `；` cleanly terminates
// prose secret tokens without breaking ASCII `,` / `;` in `.env` lines.
func isCJKProsePunctuation(orig rune) bool {
	switch orig {
	case '，', '。', '、', '；', '（', '）', '【', '】', '《', '》', '「', '」', '『', '』',
		'“', '”', '‘', '’', '！', '？', '：', '　':
		return true
	default:
		return orig >= 0x3000 && orig <= 0x303F
	}
}

func isTokenBoundaryChar(r rune) bool {
	if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
		return false
	}
	return true
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func isASCIIDigit(b byte) bool {
	return b >= '0' && b <= '9'
}

func isAllASCIIDigits(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isASCIIDigit(s[i]) {
			return false
		}
	}
	return true
}

func hasASCIIDigit(s string) bool {
	for i := 0; i < len(s); i++ {
		if isASCIIDigit(s[i]) {
			return true
		}
	}
	return false
}

func hasASCIIAlpha(s string) bool {
	for i := 0; i < len(s); i++ {
		if isASCIIAlpha(s[i]) {
			return true
		}
	}
	return false
}

func containsCJK(s string) bool {
	for _, r := range s {
		if isCJKChar(r) {
			return true
		}
	}
	return false
}
