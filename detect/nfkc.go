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

// nfkcRune implements pure-stdlib NFKC compatibility normalization for ASCII,
// fullwidth forms, compatibility spaces, ligatures, small form variants,
// superscripts/subscripts, and mathematical alphanumeric symbols, matching
// ECMAScript String.prototype.normalize("NFKC").
func nfkcRune(r rune) string {
	if r < 0x80 {
		return string(r)
	}
	// Fullwidth ASCII variants (U+FF01..U+FF5E -> U+0021..U+007E)
	if r >= 0xFF01 && r <= 0xFF5E {
		return string(r - 0xFEE0)
	}
	// Compatibility spaces
	if r == 0x00A0 || r == 0x202F || r == 0x205F || r == 0x3000 || (r >= 0x2000 && r <= 0x200A) {
		return " "
	}
	// Latin ligatures
	switch r {
	case 0xFB00:
		return "ff"
	case 0xFB01:
		return "fi"
	case 0xFB02:
		return "fl"
	case 0xFB03:
		return "ffi"
	case 0xFB04:
		return "ffl"
	case 0xFB05, 0xFB06:
		return "st"
	case 0x00B2:
		return "2"
	case 0x00B3:
		return "3"
	case 0x00B9:
		return "1"
	case 0x2070:
		return "0"
	case 0x2071:
		return "i"
	}
	if r >= 0x2074 && r <= 0x2079 {
		return string('0' + (r - 0x2070))
	}
	if r >= 0x2080 && r <= 0x2089 {
		return string('0' + (r - 0x2080))
	}
	// Small Form Variants (U+FE50..U+FE6B)
	if r >= 0xFE50 && r <= 0xFE6B {
		switch r {
		case 0xFE50:
			return ","
		case 0xFE51:
			return "、"
		case 0xFE52:
			return "."
		case 0xFE54:
			return ";"
		case 0xFE55:
			return ":"
		case 0xFE56:
			return "?"
		case 0xFE57:
			return "!"
		case 0xFE58:
			return "—"
		case 0xFE59:
			return "("
		case 0xFE5A:
			return ")"
		case 0xFE5B:
			return "{"
		case 0xFE5C:
			return "}"
		case 0xFE5F:
			return "#"
		case 0xFE60:
			return "&"
		case 0xFE61:
			return "*"
		case 0xFE62:
			return "+"
		case 0xFE63:
			return "-"
		case 0xFE64:
			return "<"
		case 0xFE65:
			return ">"
		case 0xFE66:
			return "="
		case 0xFE68:
			return "\\"
		case 0xFE69:
			return "$"
		case 0xFE6A:
			return "%"
		case 0xFE6B:
			return "@"
		}
	}
	// Mathematical Alphanumeric Symbols (U+1D400..U+1D7FF)
	if r >= 0x1D400 && r <= 0x1D7FF {
		if mapped, ok := mapMathAlnum(r); ok {
			return string(mapped)
		}
	}
	return string(r)
}

func mapMathAlnum(r rune) (rune, bool) {
	switch {
	case r >= 0x1D400 && r <= 0x1D419: // Bold A-Z
		return 'A' + (r - 0x1D400), true
	case r >= 0x1D41A && r <= 0x1D433: // Bold a-z
		return 'a' + (r - 0x1D41A), true
	case r >= 0x1D434 && r <= 0x1D44D: // Italic A-Z
		return 'A' + (r - 0x1D434), true
	case r >= 0x1D44E && r <= 0x1D467 && r != 0x1D455: // Italic a-z
		return 'a' + (r - 0x1D44E), true
	case r >= 0x1D468 && r <= 0x1D481: // Bold Italic A-Z
		return 'A' + (r - 0x1D468), true
	case r >= 0x1D482 && r <= 0x1D49B: // Bold Italic a-z
		return 'a' + (r - 0x1D482), true
	case r >= 0x1D5A0 && r <= 0x1D5B9: // Sans-Serif A-Z
		return 'A' + (r - 0x1D5A0), true
	case r >= 0x1D5BA && r <= 0x1D5D3: // Sans-Serif a-z
		return 'a' + (r - 0x1D5BA), true
	case r >= 0x1D5D4 && r <= 0x1D5ED: // Sans-Serif Bold A-Z
		return 'A' + (r - 0x1D5D4), true
	case r >= 0x1D5EE && r <= 0x1D607: // Sans-Serif Bold a-z
		return 'a' + (r - 0x1D5EE), true
	case r >= 0x1D608 && r <= 0x1D621: // Sans-Serif Italic A-Z
		return 'A' + (r - 0x1D608), true
	case r >= 0x1D622 && r <= 0x1D63B: // Sans-Serif Italic a-z
		return 'a' + (r - 0x1D622), true
	case r >= 0x1D63C && r <= 0x1D655: // Sans-Serif Bold Italic A-Z
		return 'A' + (r - 0x1D63C), true
	case r >= 0x1D656 && r <= 0x1D66F: // Sans-Serif Bold Italic a-z
		return 'a' + (r - 0x1D656), true
	case r >= 0x1D670 && r <= 0x1D689: // Monospace A-Z
		return 'A' + (r - 0x1D670), true
	case r >= 0x1D68A && r <= 0x1D6A3: // Monospace a-z
		return 'a' + (r - 0x1D68A), true
	case r >= 0x1D7CE && r <= 0x1D7FF: // Mathematical Digits (5 blocks of 10)
		return '0' + ((r - 0x1D7CE) % 10), true
	default:
		return 0, false
	}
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
