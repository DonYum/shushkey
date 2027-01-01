package detect

import (
	"math"
	"strings"
)

type charClass uint8

const (
	classLower charClass = iota
	classUpper
	classDigit
	classSymbol
)

func classifyASCII(b byte) charClass {
	switch {
	case b >= 'a' && b <= 'z':
		return classLower
	case b >= 'A' && b <= 'Z':
		return classUpper
	case b >= '0' && b <= '9':
		return classDigit
	default:
		return classSymbol
	}
}

func toLowerASCII(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}

// ScoreRandomness computes the code-aware character-pair randomness score in [0, 1]
// using the default embedded ruleset.
func ScoreRandomness(value string) float64 {
	return DefaultEngine().ScoreRandomness(value)
}

// ScoreRandomness computes the code-aware character-pair randomness score in [0, 1].
// It replaces pure Shannon entropy so short mixed-class passwords (e.g. "s3cr3t!99")
// score high while English words and camelCase/snake_case identifiers score low.
func (e *Engine) ScoreRandomness(value string) float64 {
	n := len(value)
	if n < 2 {
		return 0
	}

	var seen [128]bool
	uniqueCount := 0
	hasLower, hasUpper, hasDigit, hasSymbol := false, false, false, false
	onlySnakeKebabSym := true

	for i := 0; i < n; i++ {
		b := value[i]
		if b < 0x21 || b > 0x7E {
			return 0
		}
		if !seen[b] {
			seen[b] = true
			uniqueCount++
		}
		switch classifyASCII(b) {
		case classLower:
			hasLower = true
		case classUpper:
			hasUpper = true
		case classDigit:
			hasDigit = true
		case classSymbol:
			hasSymbol = true
			if b != '_' && b != '-' {
				onlySnakeKebabSym = false
			}
		}
	}

	sum := 0.0
	for i := 0; i < n-1; i++ {
		a := value[i]
		b := value[i+1]
		ca := classifyASCII(a)
		cb := classifyASCII(b)

		var pairScore float64
		if a == b {
			pairScore = 0.0
		} else if ca == classDigit && cb == classDigit {
			diff := int(a) - int(b)
			if diff == 1 || diff == -1 {
				pairScore = 0.10
			} else {
				pairScore = 0.35
			}
		} else if (ca == classLower || ca == classUpper) && (cb == classLower || cb == classUpper) {
			la := toLowerASCII(a)
			lb := toLowerASCII(b)
			pairKey := string([]byte{la, lb})
			if e.commonBigrams[pairKey] {
				if ca == cb {
					pairScore = 0.20
				} else if ca == classUpper && cb == classLower {
					pairScore = 0.25
				} else {
					pairScore = 0.40
				}
			} else {
				diff := int(la) - int(lb)
				if ca == cb && (diff == 1 || diff == -1) {
					pairScore = 0.25
				} else if ca == cb {
					pairScore = 0.85
				} else {
					pairScore = 0.95
				}
			}
		} else if ca == classSymbol && cb == classSymbol {
			pairScore = 0.80
		} else {
			// Cross-class transition.
			isSepWithLetter := ((a == '_' || a == '-') && (cb == classLower || cb == classUpper)) ||
				((b == '_' || b == '-') && (ca == classLower || ca == classUpper))
			isSepWithDigit := ((a == '_' || a == '-') && cb == classDigit) ||
				((b == '_' || b == '-') && ca == classDigit)
			switch {
			case isSepWithLetter:
				pairScore = 0.35
			case isSepWithDigit:
				pairScore = 0.90
			default:
				pairScore = 0.95
			}
		}
		sum += pairScore
	}

	avg := sum / float64(n-1)

	minUnique := e.rules.L3Config.MinUniqueChars
	if minUnique <= 0 {
		minUnique = 3
	}
	if uniqueCount < minUnique {
		avg *= 0.25
	}

	if !hasDigit && !hasSymbol && n < 12 {
		avg *= 0.75
	}

	classCount := 0
	if hasLower {
		classCount++
	}
	if hasUpper {
		classCount++
	}
	if hasDigit {
		classCount++
	}
	if hasSymbol {
		classCount++
	}
	if classCount >= 3 {
		avg += 0.08
		if avg > 1.0 {
			avg = 1.0
		}
	}

	if !hasDigit && hasSymbol && onlySnakeKebabSym && avg < 0.60 {
		avg *= 0.80
	}

	return math.Round(avg*1000) / 1000
}

func (e *Engine) isAllowlistedValue(val string) bool {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return true
	}
	lower := strings.ToLower(trimmed)
	if e.allowExact[lower] || e.allowExact[strings.ReplaceAll(lower, "-", "_")] {
		return true
	}
	for _, re := range e.allowValuePatterns {
		if re.MatchString(trimmed) {
			return true
		}
	}
	return false
}
