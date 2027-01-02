package detect

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"
)

type compiledL1Rule struct {
	rule         L1Rule
	re           *regexp.Regexp
	excludeExact map[string]bool
}

type kwEntry struct {
	text         string
	runes        []rune
	isZh         bool
	isPassword   bool
	isPaired     bool
	kind         Kind
	defaultLabel string
}

type charSpan struct {
	start int
	end   int
}

type candidate struct {
	ruleID   string
	layer    Layer
	kind     Kind
	label    string
	hasLabel bool
	cStart   int
	cEnd     int
	score    float64
}

type lineInfo struct {
	cStart int
	cEnd   int // excludes '\n'
}

type kwIndex struct {
	ascii [128][]kwEntry
	other map[rune][]kwEntry
}

func buildKWIndex(entries []kwEntry) kwIndex {
	idx := kwIndex{
		other: make(map[rune][]kwEntry),
	}
	for _, kw := range entries {
		if len(kw.runes) == 0 {
			continue
		}
		r0 := kw.runes[0]
		if r0 < 128 {
			idx.ascii[r0] = append(idx.ascii[r0], kw)
			if r0 >= 'a' && r0 <= 'z' {
				idx.ascii[r0-('a'-'A')] = append(idx.ascii[r0-('a'-'A')], kw)
			}
		} else {
			idx.other[r0] = append(idx.other[r0], kw)
		}
	}
	return idx
}

func (idx *kwIndex) lookup(r rune) []kwEntry {
	if r < 128 {
		return idx.ascii[r]
	}
	return idx.other[r]
}

// Engine executes the 3-layer shushkey detection pipeline using a loaded RuleSet.
// Engine is safe for concurrent use by multiple goroutines after construction.
type Engine struct {
	rules              *RuleSet
	zwSet              map[rune]bool
	l1Rules            []compiledL1Rule
	commonBigrams      map[string]bool
	allowExact         map[string]bool
	allowValuePatterns []*regexp.Regexp
	exclusionPatterns  []*regexp.Regexp
	pairedIndex        kwIndex
	contextIndex       kwIndex
	envKeywords        []string
	envIgnoreSuffixes  []string
}

var (
	defaultEngineOnce sync.Once
	defaultEngine     *Engine
	defaultEngineErr  error
)

// NewEngine compiles a RuleSet into a thread-safe Engine.
func NewEngine(rs *RuleSet) (*Engine, error) {
	if rs == nil {
		rs = DefaultRuleSet()
	}
	zwSet, err := parseZeroWidthSet(rs.Preprocessing.ZeroWidthChars)
	if err != nil {
		return nil, err
	}

	e := &Engine{
		rules:             rs,
		zwSet:             zwSet,
		commonBigrams:     make(map[string]bool, len(rs.L3Config.CommonEnglishBigrams)),
		allowExact:        make(map[string]bool, len(rs.Allowlist.ExactValues)+len(rs.Allowlist.TypeAnnotations)+len(rs.Allowlist.AlgorithmValues)),
		envKeywords:       make([]string, 0, len(rs.L2Config.EnvKeyKeywords)),
		envIgnoreSuffixes: make([]string, 0, len(rs.L2Config.EnvKeyIgnoreSuffixes)),
	}

	for _, bg := range strings.Fields(rs.L3Config.CommonEnglishBigrams) {
		e.commonBigrams[strings.ToLower(bg)] = true
	}
	for _, s := range rs.Allowlist.ExactValues {
		e.allowExact[strings.ToLower(s)] = true
	}
	for _, s := range rs.Allowlist.TypeAnnotations {
		e.allowExact[strings.ToLower(s)] = true
	}
	for _, s := range rs.Allowlist.AlgorithmValues {
		e.allowExact[strings.ToLower(s)] = true
	}
	for _, p := range rs.Allowlist.ValuePatterns {
		re, err := regexp.Compile(p)
		if err != nil {
			return nil, fmt.Errorf("detect: compile allowlist pattern %q: %w", p, err)
		}
		e.allowValuePatterns = append(e.allowValuePatterns, re)
	}
	for _, p := range rs.Allowlist.ExclusionSpanPatterns {
		re, err := regexp.Compile(p)
		if err != nil {
			return nil, fmt.Errorf("detect: compile exclusion pattern %q: %w", p, err)
		}
		e.exclusionPatterns = append(e.exclusionPatterns, re)
	}

	for _, r := range rs.L1Rules {
		cr := compiledL1Rule{
			rule:         r,
			excludeExact: make(map[string]bool, len(r.ExcludeExact)),
		}
		for _, ex := range r.ExcludeExact {
			cr.excludeExact[ex] = true
		}
		if r.MatchMode == "regex" {
			re, err := regexp.Compile(r.Pattern)
			if err != nil {
				return nil, fmt.Errorf("detect: compile L1 rule %q: %w", r.ID, err)
			}
			cr.re = re
		}
		e.l1Rules = append(e.l1Rules, cr)
	}

	for _, kw := range rs.L2Config.EnvKeyKeywords {
		e.envKeywords = append(e.envKeywords, strings.ToUpper(kw))
	}
	for _, suf := range rs.L2Config.EnvKeyIgnoreSuffixes {
		e.envIgnoreSuffixes = append(e.envIgnoreSuffixes, strings.ToUpper(suf))
	}

	addKW := func(list *[]kwEntry, words []string, isZh, isPassword, isPaired bool, kind Kind) {
		for _, w := range words {
			lower := w
			if !isZh {
				lower = strings.ToLower(w)
			}
			*list = append(*list, kwEntry{
				text:         lower,
				runes:        []rune(lower),
				isZh:         isZh,
				isPassword:   isPassword,
				isPaired:     isPaired,
				kind:         kind,
				defaultLabel: w,
			})
		}
	}

	var pairedKeywords []kwEntry
	addKW(&pairedKeywords, rs.L2Config.PairedKeywordsZH, true, true, true, KindPassword)
	addKW(&pairedKeywords, rs.L2Config.PairedKeywordsEN, false, true, true, KindPassword)
	sort.SliceStable(pairedKeywords, func(i, j int) bool {
		return len(pairedKeywords[i].runes) > len(pairedKeywords[j].runes)
	})
	e.pairedIndex = buildKWIndex(pairedKeywords)

	var contextKeywords []kwEntry
	addKW(&contextKeywords, rs.L2Config.PasswordKeywordsZH, true, true, false, KindPassword)
	addKW(&contextKeywords, rs.L2Config.SecretKeywordsZH, true, false, false, KindAPIKey)
	addKW(&contextKeywords, rs.L2Config.PasswordKeywordsEN, false, true, false, KindPassword)
	addKW(&contextKeywords, rs.L2Config.SecretKeywordsEN, false, false, false, KindAPIKey)
	sort.SliceStable(contextKeywords, func(i, j int) bool {
		return len(contextKeywords[i].runes) > len(contextKeywords[j].runes)
	})
	e.contextIndex = buildKWIndex(contextKeywords)

	return e, nil
}

// DefaultEngine returns the singleton Engine initialized from the embedded rules/rules.json.
func DefaultEngine() *Engine {
	defaultEngineOnce.Do(func() {
		defaultEngine, defaultEngineErr = NewEngine(DefaultRuleSet())
	})
	if defaultEngineErr != nil {
		panic(defaultEngineErr)
	}
	return defaultEngine
}

// Scan detects all secrets in input using the default engine.
func Scan(input string) []Match {
	return DefaultEngine().Scan(input)
}

// Rewrite detects secrets and replaces them with placeholders using the default engine.
func Rewrite(input string, opts ...RewriteOptions) RewriteResult {
	var opt RewriteOptions
	if len(opts) > 0 {
		opt = opts[0]
	}
	return DefaultEngine().Rewrite(input, opt)
}

// RewriteMatches replaces only the provided non-overlapping matches in input with placeholders.
func RewriteMatches(input string, matches []Match, opts ...RewriteOptions) RewriteResult {
	var opt RewriteOptions
	if len(opts) > 0 {
		opt = opts[0]
	}
	return DefaultEngine().RewriteMatches(input, matches, opt)
}

// RewriteRange converts a manual UTF-8 byte range [byteStart, byteEnd) into a placeholder.
func RewriteRange(input string, byteStart, byteEnd int, opts ManualRangeOptions) (RewriteResult, error) {
	return DefaultEngine().RewriteRange(input, byteStart, byteEnd, opts)
}

// RewriteUTF16Range converts a manual UTF-16 code-unit range [utf16Start, utf16End) into a placeholder.
func RewriteUTF16Range(input string, utf16Start, utf16End int, opts ManualRangeOptions) (RewriteResult, error) {
	return DefaultEngine().RewriteUTF16Range(input, utf16Start, utf16End, opts)
}

// Scan runs preprocessing, exclusion scanning, L1, L2, and L3 detection, then resolves overlaps.
func (e *Engine) Scan(input string) []Match {
	if input == "" {
		return nil
	}
	prep := preprocess(input, e.rules.Limits.MaxInputBytes, e.zwSet)
	if len(prep.normRunes) == 0 {
		return nil
	}

	excluded := e.findExclusionSpans(&prep)
	candidates := make([]candidate, 0, 8)

	e.scanL1(&prep, excluded, &candidates)
	e.scanL2L3(&prep, excluded, &candidates)

	if len(candidates) == 0 {
		return nil
	}

	return e.resolveCandidates(&prep, candidates)
}

// Rewrite replaces every detected secret in input with its formatted placeholder.
func (e *Engine) Rewrite(input string, opts RewriteOptions) RewriteResult {
	return e.RewriteMatches(input, e.Scan(input), opts)
}

// RewriteMatches replaces only the specified matches in input with formatted placeholders.
func (e *Engine) RewriteMatches(input string, matches []Match, opts RewriteOptions) RewriteResult {
	if len(matches) == 0 {
		return RewriteResult{
			Original:  input,
			Rewritten: input,
		}
	}

	ordered := matches
	needsSort := false
	for i := 1; i < len(matches); i++ {
		if matches[i].Start < matches[i-1].Start {
			needsSort = true
			break
		}
	}
	if needsSort {
		ordered = make([]Match, len(matches))
		copy(ordered, matches)
		sort.SliceStable(ordered, func(i, j int) bool {
			return ordered[i].Start < ordered[j].Start
		})
	}

	startIdx := opts.StartIndex
	if startIdx <= 0 {
		startIdx = 1
	}
	placeholderFn := opts.Placeholder
	if placeholderFn == nil {
		placeholderFn = DefaultPlaceholder
	}

	var b strings.Builder
	b.Grow(len(input))
	replacements := make([]Replacement, 0, len(ordered))
	keptMatches := make([]Match, 0, len(ordered))
	cursor := 0
	for _, m := range ordered {
		if m.Start < cursor || m.Start >= m.End || m.End > len(input) {
			continue
		}
		idx := len(keptMatches)
		handle := ""
		if idx < len(opts.Handles) && opts.Handles[idx] != "" {
			handle = opts.Handles[idx]
		} else {
			handle = fmt.Sprintf("T%d", startIdx+idx)
		}
		ph := placeholderFn(handle, m)
		b.WriteString(input[cursor:m.Start])
		b.WriteString(ph)
		cursor = m.End
		keptMatches = append(keptMatches, m)
		replacements = append(replacements, Replacement{
			Handle:      handle,
			Placeholder: ph,
			Match:       m,
		})
	}
	b.WriteString(input[cursor:])

	return RewriteResult{
		Original:     input,
		Rewritten:    b.String(),
		Matches:      keptMatches,
		Replacements: replacements,
	}
}

// RewriteRange converts a manually selected UTF-8 byte range [byteStart, byteEnd) into a placeholder.
func (e *Engine) RewriteRange(input string, byteStart, byteEnd int, opts ManualRangeOptions) (RewriteResult, error) {
	if byteStart < 0 || byteEnd > len(input) || byteStart >= byteEnd {
		return RewriteResult{}, fmt.Errorf("detect: invalid byte range [%d, %d) for input length %d", byteStart, byteEnd, len(input))
	}
	if !utf8.RuneStart(input[byteStart]) || (byteEnd < len(input) && !utf8.RuneStart(input[byteEnd])) {
		return RewriteResult{}, fmt.Errorf("detect: byte range [%d, %d) is not on UTF-8 rune boundaries", byteStart, byteEnd)
	}
	uStart := utf16Len(input[:byteStart])
	uEnd := uStart + utf16Len(input[byteStart:byteEnd])
	return e.buildManualRewrite(input, byteStart, byteEnd, uStart, uEnd, opts), nil
}

// RewriteUTF16Range converts a manually selected UTF-16 code-unit range [utf16Start, utf16End) into a placeholder.
func (e *Engine) RewriteUTF16Range(input string, utf16Start, utf16End int, opts ManualRangeOptions) (RewriteResult, error) {
	if utf16Start < 0 || utf16Start >= utf16End {
		return RewriteResult{}, fmt.Errorf("detect: invalid UTF-16 range [%d, %d)", utf16Start, utf16End)
	}
	byteStart, ok1 := utf16OffsetToByte(input, utf16Start)
	byteEnd, ok2 := utf16OffsetToByte(input, utf16End)
	if !ok1 || !ok2 {
		return RewriteResult{}, fmt.Errorf("detect: UTF-16 range [%d, %d) out of bounds or splits surrogate pair", utf16Start, utf16End)
	}
	return e.buildManualRewrite(input, byteStart, byteEnd, utf16Start, utf16End, opts), nil
}

func (e *Engine) buildManualRewrite(input string, bStart, bEnd, uStart, uEnd int, opts ManualRangeOptions) RewriteResult {
	handle := opts.Handle
	if handle == "" {
		handle = "T1"
	}
	kind := opts.Kind
	if kind == "" {
		kind = KindGeneric
	}
	label := opts.Label
	if label == "" {
		label = "手动标记凭据"
	}
	phFn := opts.Placeholder
	if phFn == nil {
		phFn = DefaultPlaceholder
	}
	val := input[bStart:bEnd]
	m := Match{
		RuleID:     "manual_selection",
		Layer:      LayerL2,
		Kind:       kind,
		Label:      label,
		Value:      val,
		Start:      bStart,
		End:        bEnd,
		UTF16Start: uStart,
		UTF16End:   uEnd,
		Score:      1.0,
	}
	ph := phFn(handle, m)
	rewritten := input[:bStart] + ph + input[bEnd:]
	return RewriteResult{
		Original:  input,
		Rewritten: rewritten,
		Matches:   []Match{m},
		Replacements: []Replacement{{
			Handle:      handle,
			Placeholder: ph,
			Match:       m,
		}},
	}
}

func utf16Len(s string) int {
	n := 0
	for _, r := range s {
		if r > 0xFFFF {
			n += 2
		} else {
			n++
		}
	}
	return n
}

func utf16OffsetToByte(s string, target int) (int, bool) {
	u := 0
	for i, r := range s {
		if u == target {
			return i, true
		}
		if r > 0xFFFF {
			u += 2
		} else {
			u++
		}
		if u > target {
			return 0, false
		}
	}
	if u == target {
		return len(s), true
	}
	return 0, false
}

func (e *Engine) findExclusionSpans(prep *preprocessed) []charSpan {
	hasBase64 := strings.Contains(prep.norm, ";base64,")
	hasToolID := strings.Contains(prep.norm, "_id\"")
	if !hasBase64 && !hasToolID {
		return nil
	}
	var spans []charSpan
	for _, re := range e.exclusionPatterns {
		pat := re.String()
		if strings.Contains(pat, ";base64,") && !hasBase64 {
			continue
		}
		if strings.Contains(pat, "tool_call_id") && !hasToolID {
			continue
		}
		locs := re.FindAllStringIndex(prep.norm, -1)
		for _, loc := range locs {
			spans = append(spans, charSpan{
				start: prep.normByteToChar[loc[0]],
				end:   prep.normByteToChar[loc[1]],
			})
		}
	}
	return spans
}

func overlapsAny(spans []charSpan, start, end int) bool {
	for _, s := range spans {
		if start < s.end && end > s.start {
			return true
		}
	}
	return false
}

func (e *Engine) scanL1(prep *preprocessed, excluded []charSpan, out *[]candidate) {
	maxMatches := e.rules.Limits.MaxMatches
	for _, cr := range e.l1Rules {
		if len(*out) >= maxMatches {
			return
		}
		if cr.rule.LiteralHint != "" && !strings.Contains(prep.norm, cr.rule.LiteralHint) {
			continue
		}
		missingHint := false
		for _, h := range cr.rule.LiteralHints {
			if !strings.Contains(prep.norm, h) {
				missingHint = true
				break
			}
		}
		if missingHint {
			continue
		}
		if cr.rule.MatchMode == "pem" {
			e.scanPEM(prep, cr.rule, excluded, out)
			continue
		}
		if cr.re == nil {
			continue
		}
		locs := cr.re.FindAllStringSubmatchIndex(prep.norm, -1)
		for _, loc := range locs {
			if len(*out) >= maxMatches {
				return
			}
			grp := cr.rule.CaptureGroup
			if grp*2+1 >= len(loc) {
				continue
			}
			bStart := loc[grp*2]
			bEnd := loc[grp*2+1]
			if bStart < 0 || bEnd <= bStart {
				continue
			}
			cStart := prep.normByteToChar[bStart]
			cEnd := prep.normByteToChar[bEnd]
			if overlapsAny(excluded, cStart, cEnd) {
				continue
			}
			if cr.rule.BoundaryMode == "token" {
				if cStart > 0 && !isTokenBoundaryChar(prep.normRunes[cStart-1]) {
					continue
				}
				if cEnd < len(prep.normRunes) && !isTokenBoundaryChar(prep.normRunes[cEnd]) {
					continue
				}
			}
			val := prep.norm[bStart:bEnd]
			if cr.rule.MinLen > 0 && len(val) < cr.rule.MinLen {
				continue
			}
			if cr.rule.MaxLen > 0 && len(val) > cr.rule.MaxLen {
				continue
			}
			if cr.rule.RequireDigit && !hasASCIIDigit(val) {
				continue
			}
			if cr.rule.RequireAlpha && !hasASCIIAlpha(val) {
				continue
			}
			if cr.excludeExact[val] {
				continue
			}
			excludedBySuffix := false
			for _, suf := range cr.rule.ExcludeSuffixes {
				if strings.HasSuffix(val, suf) {
					excludedBySuffix = true
					break
				}
			}
			if excludedBySuffix {
				continue
			}
			if cr.rule.CaptureGroup > 0 && e.isAllowlistedValue(val) {
				continue
			}
			*out = append(*out, candidate{
				ruleID: cr.rule.ID,
				layer:  LayerL1,
				kind:   cr.rule.Kind,
				label:  cr.rule.DefaultLabel,
				cStart: cStart,
				cEnd:   cEnd,
				score:  1.0,
			})
		}
	}
}

func (e *Engine) scanPEM(prep *preprocessed, rule L1Rule, excluded []charSpan, out *[]candidate) {
	const beginPrefix = "-----BEGIN "
	const endPrefix = "-----END "
	const keyMarker = "PRIVATE KEY-----"
	s := prep.norm
	if !strings.Contains(s, endPrefix) {
		return
	}
	maxPEM := e.rules.Limits.MaxPEMLength
	pos := 0
	nextEnd := -1
	for pos < len(s) {
		idx := strings.Index(s[pos:], beginPrefix)
		if idx < 0 {
			return
		}
		start := pos + idx
		lineEnd := strings.IndexByte(s[start:], '\n')
		headerEnd := len(s)
		if lineEnd >= 0 {
			headerEnd = start + lineEnd
		}
		header := strings.TrimRight(s[start:headerEnd], "\r")
		if !strings.HasSuffix(header, keyMarker) {
			pos = start + len(beginPrefix)
			continue
		}
		if nextEnd < headerEnd {
			rel := strings.Index(s[headerEnd:], endPrefix)
			if rel < 0 {
				return
			}
			nextEnd = headerEnd + rel
		}
		searchEnd := start + maxPEM
		if searchEnd > len(s) {
			searchEnd = len(s)
		}
		if nextEnd >= searchEnd {
			pos = headerEnd
			continue
		}
		footerStart := nextEnd
		footerLineEnd := strings.IndexByte(s[footerStart:searchEnd], '\n')
		footerEnd := searchEnd
		if footerLineEnd >= 0 {
			footerEnd = footerStart + footerLineEnd
		}
		footer := strings.TrimRight(s[footerStart:footerEnd], "\r")
		if !strings.HasSuffix(footer, keyMarker) {
			pos = footerStart + len(endPrefix)
			continue
		}
		actualEnd := footerStart + len(footer)
		cStart := prep.normByteToChar[start]
		cEnd := prep.normByteToChar[actualEnd]
		if !overlapsAny(excluded, cStart, cEnd) {
			*out = append(*out, candidate{
				ruleID: rule.ID,
				layer:  LayerL1,
				kind:   rule.Kind,
				label:  rule.DefaultLabel,
				cStart: cStart,
				cEnd:   cEnd,
				score:  1.0,
			})
		}
		pos = actualEnd
	}
}

func splitLines(prep *preprocessed) []lineInfo {
	lines := make([]lineInfo, 0, 16)
	start := 0
	for i, r := range prep.normRunes {
		if r == '\n' {
			end := i
			if end > start && prep.normRunes[end-1] == '\r' {
				end--
			}
			lines = append(lines, lineInfo{cStart: start, cEnd: end})
			start = i + 1
		}
	}
	end := len(prep.normRunes)
	if end > start && prep.normRunes[end-1] == '\r' {
		end--
	}
	lines = append(lines, lineInfo{cStart: start, cEnd: end})
	return lines
}

func (e *Engine) scanL2L3(prep *preprocessed, excluded []charSpan, out *[]candidate) {
	lines := splitLines(prep)
	maxLine := e.rules.Limits.MaxLineLength
	maxMatches := e.rules.Limits.MaxMatches

	for i := 0; i < len(lines); i++ {
		if len(*out) >= maxMatches {
			return
		}
		ln := lines[i]
		if ln.cEnd <= ln.cStart || (ln.cEnd-ln.cStart) > maxLine {
			continue
		}
		if overlapsAny(excluded, ln.cStart, ln.cEnd) && isFullyExcluded(excluded, ln.cStart, ln.cEnd) {
			continue
		}

		// 4A: .env KEY=VALUE lines (strictly single-line; empty assignment never crosses newline).
		if e.tryScanEnvLine(prep, ln, excluded, out) {
			continue
		}

		var nextLine *lineInfo
		if i+1 < len(lines) {
			nextLine = &lines[i+1]
		}

		// 4B: Paired credentials (inline & next-line: 账号密码：user / pw, login:\nuser:pw).
		consumed := e.scanPairedLine(prep, ln, nextLine, excluded, out)

		// 4C: Inline & next-line Chinese/English context keywords.
		e.scanContextLine(prep, ln, nextLine, consumed, excluded, out)
	}
}

func isFullyExcluded(excluded []charSpan, start, end int) bool {
	for _, s := range excluded {
		if s.start <= start && s.end >= end {
			return true
		}
	}
	return false
}

func (e *Engine) tryScanEnvLine(prep *preprocessed, ln lineInfo, excluded []charSpan, out *[]candidate) bool {
	lineStr := prep.sliceNormChars(ln.cStart, ln.cEnd)
	p := ln.cStart
	for p < ln.cEnd && (prep.normRunes[p] == ' ' || prep.normRunes[p] == '\t') {
		p++
	}
	if p >= ln.cEnd || prep.normRunes[p] == '#' {
		return false
	}

	// Optional "export " prefix
	if p+7 <= ln.cEnd && prep.sliceNormChars(p, p+6) == "export" && (prep.normRunes[p+6] == ' ' || prep.normRunes[p+6] == '\t') {
		p += 6
		for p < ln.cEnd && (prep.normRunes[p] == ' ' || prep.normRunes[p] == '\t') {
			p++
		}
	}

	keyStart := p
	if keyStart >= ln.cEnd {
		return false
	}
	first := prep.normRunes[keyStart]
	if !((first >= 'A' && first <= 'Z') || (first >= 'a' && first <= 'z') || first == '_') {
		return false
	}
	p++
	for p < ln.cEnd {
		r := prep.normRunes[p]
		if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' {
			p++
		} else {
			break
		}
	}
	keyEnd := p

	// Optional spaces before '='
	for p < ln.cEnd && (prep.normRunes[p] == ' ' || prep.normRunes[p] == '\t') {
		p++
	}
	if p >= ln.cEnd || prep.normRunes[p] != '=' {
		return false
	}
	// Reject '==' comparison expressions
	if p+1 < ln.cEnd && prep.normRunes[p+1] == '=' {
		return false
	}
	p++ // consume '='

	key := prep.sliceNormChars(keyStart, keyEnd)
	if !e.isSensitiveEnvKey(key) {
		return false
	}
	_ = lineStr

	// Skip spaces/tabs after '='
	for p < ln.cEnd && (prep.normRunes[p] == ' ' || prep.normRunes[p] == '\t') {
		p++
	}
	// Empty assignment (e.g. FOO_PASSWORD=\nBAR=1): mark line handled and NEVER cross newline!
	if p >= ln.cEnd {
		return true
	}

	var vStart, vEnd int
	q := prep.normRunes[p]
	if q == '"' || q == '\'' {
		vStart = p + 1
		vEnd = -1
		for j := vStart; j < ln.cEnd; j++ {
			if prep.normRunes[j] == '\\' && j+1 < ln.cEnd {
				j++
				continue
			}
			if prep.normRunes[j] == q {
				vEnd = j
				break
			}
		}
		if vEnd < 0 {
			// Unterminated quote: take rest of line trimmed.
			vEnd = trimRightSpace(prep, vStart, ln.cEnd)
		}
	} else {
		// Unquoted .env value: keep '#', ',', ';' intact (pasteshield #172).
		vStart = p
		vEnd = trimRightSpace(prep, vStart, ln.cEnd)
		// Skip pure comment starting with "# "
		if vStart < vEnd && prep.normRunes[vStart] == '#' && (vStart+1 == vEnd || prep.normRunes[vStart+1] == ' ' || prep.normRunes[vStart+1] == '\t') {
			return true
		}
	}

	if vEnd > vStart {
		e.evalContextCandidate(prep, vStart, vEnd, false, KindEnv, key, "l2_env_assignment", excluded, out)
	}
	return true
}

func (e *Engine) isSensitiveEnvKey(key string) bool {
	upper := strings.ToUpper(key)
	for _, suf := range e.envIgnoreSuffixes {
		if strings.HasSuffix(upper, suf) {
			return false
		}
	}
	// Check multi-part keywords first (e.g. API_KEY, PRIVATE_KEY, CLIENT_SECRET).
	for _, kw := range e.envKeywords {
		if strings.Contains(kw, "_") && strings.Contains(upper, kw) {
			return true
		}
	}
	segments := strings.Split(upper, "_")
	for _, seg := range segments {
		if seg == "" {
			continue
		}
		for _, kw := range e.envKeywords {
			if strings.Contains(kw, "_") {
				continue
			}
			if seg == kw {
				return true
			}
			// Allow compound segment suffix like DBPASSWORD / MYSECRET / AUTHTOKEN
			// while excluding short "PASS" (to avoid BYPASS/COMPASS) and "PWD".
			if len(kw) >= 5 && strings.HasSuffix(seg, kw) {
				return true
			}
		}
	}
	return false
}

func scanQuotedEnd(prep *preprocessed, start, end int, q rune) int {
	for j := start; j < end; j++ {
		if prep.normRunes[j] == '\\' && j+1 < end {
			j++
			continue
		}
		if prep.normRunes[j] == q {
			return j
		}
	}
	return -1
}

func isQuoteRune(r rune) bool {
	return r == '"' || r == '\'' || r == '`'
}

func isPairDelimRune(r rune) bool {
	return r == '/' || r == ':' || r == ',' || r == ';'
}

func (e *Engine) parsePairedSpan(prep *preprocessed, start, end int, isNextLine bool) (vStart, vEnd, nextPos int, ok bool) {
	p := start
	if isNextLine {
		p = skipSpaces(prep, p, end)
		end = trimRightSpace(prep, p, end)
		if end <= p {
			return 0, 0, 0, false
		}
		first := prep.normRunes[p]
		if first == '#' || first == '>' || first == '-' || first == '*' {
			return 0, 0, 0, false
		}
		// Only unwrap outer quotes when the opening quote's matching closing quote is the final char
		// (whole-line wrap like "`admin / 123456`"), NOT separately quoted tokens like `"admin" / "123456"`.
		if isQuoteRune(first) && scanQuotedEnd(prep, p+1, end, first) == end-1 {
			p++
			end--
		}
		if end <= p {
			return 0, 0, 0, false
		}
		if looksLikeKeyValueLine(prep.sliceNormChars(p, end)) {
			return 0, 0, 0, false
		}
	}

	// Scan username token: distinguish separately quoted username ("admin" / "123456")
	// from inline whole-pair wrappers ("admin / s3cr3t!99"，请尽快登录).
	uStart := p
	var uEnd int
	if p < end && isQuoteRune(prep.normRunes[p]) {
		if cj := scanQuotedEnd(prep, p+1, end, prep.normRunes[p]); cj > p {
			after := skipSpaces(prep, cj+1, end)
			hasSep := after < end && isPairDelimRune(prep.normRunes[after])
			rhs := skipSpaces(prep, after+1, end)
			rhsQuoted := false
			if hasSep && rhs < end && isQuoteRune(prep.normRunes[rhs]) {
				if rj := scanQuotedEnd(prep, rhs+1, end, prep.normRunes[rhs]); rj > rhs && !containsCJK(prep.sliceNormChars(rhs+1, rj)) {
					rhsQuoted = true
				}
			}
			innerHasSep := strings.ContainsAny(prep.sliceNormChars(p+1, cj), "/:,;")
			if hasSep && (rhsQuoted || !innerHasSep || prep.normRunes[after] == '/') {
				uStart = p + 1
				uEnd = cj
				p = cj + 1
			} else {
				p++
				end = cj
			}
		} else if !isNextLine && prep.normRunes[p] == '`' {
			p++
		}
	}
	if uEnd == 0 {
		uStart = p
		for p < end {
			r := prep.normRunes[p]
			if r == ' ' || r == '\t' || isPairDelimRune(r) || isCJKProsePunctuation(prep.origRunes[p]) {
				break
			}
			p++
		}
		uEnd = p
	}
	if uEnd <= uStart {
		return 0, 0, 0, false
	}
	// Skip URL schemes like http:// or https://
	username := strings.ToLower(prep.sliceNormChars(uStart, uEnd))
	if (username == "http" || username == "https" || username == "ftp") && p+2 < end && prep.sliceNormChars(p, p+3) == "://" {
		return 0, 0, 0, false
	}

	// Scan pair delimiter: " / ", "/", ":", ", ", "，"
	p = skipSpaces(prep, p, end)
	if p >= end {
		return 0, 0, 0, false
	}
	delim := prep.normRunes[p]
	if !isPairDelimRune(delim) {
		return 0, 0, 0, false
	}

	// On next-line values, if delim is ':' and the left-hand token is itself a context keyword
	// (e.g. "password: xxx" or "密码：xxx"), defer to the next line's own context scanner.
	if isNextLine && delim == ':' {
		if _, kwEnd, matched := matchKeywordAt(prep, uStart, uEnd, &e.contextIndex); matched && kwEnd == uEnd {
			return 0, 0, 0, false
		}
	}

	p = skipSpaces(prep, p+1, end)
	if p >= end {
		return 0, 0, 0, false
	}

	vStart, vEnd, nextPos = scanProseValue(prep, p, end)
	if vEnd <= vStart {
		return 0, 0, 0, false
	}
	return vStart, vEnd, nextPos, true
}

func (e *Engine) scanPairedLine(prep *preprocessed, ln lineInfo, nextLine *lineInfo, excluded []charSpan, out *[]candidate) []charSpan {
	var consumed []charSpan
	pos := ln.cStart
	for pos < ln.cEnd {
		kw, kwEnd, ok := matchKeywordAt(prep, pos, ln.cEnd, &e.pairedIndex)
		if !ok {
			pos++
			continue
		}
		// English keyword boundary check
		if !kw.isZh {
			if pos > ln.cStart && isIdentChar(prep.normRunes[pos-1]) {
				pos++
				continue
			}
			if kwEnd < ln.cEnd && isIdentChar(prep.normRunes[kwEnd]) {
				pos++
				continue
			}
		}

		p := skipMarkdownWrap(prep, kwEnd, ln.cEnd)
		// Require separator ':', '=', or space after paired keyword.
		if p >= ln.cEnd {
			pos = kwEnd
			continue
		}
		sep := prep.normRunes[p]
		hasColon := false
		if sep == ':' || sep == '=' {
			hasColon = sep == ':'
			p++
			p = skipMarkdownWrap(prep, p, ln.cEnd)
		} else if sep == ' ' || sep == '\t' {
			// allow whitespace separator
		} else {
			pos = kwEnd
			continue
		}
		p = skipSpaces(prep, p, ln.cEnd)
		if p < ln.cEnd {
			if vStart, vEnd, nextPos, matched := e.parsePairedSpan(prep, p, ln.cEnd, false); matched {
				label := extractSemanticLabel(prep, ln.cStart, pos, kwEnd, kw.isZh)
				e.evalContextCandidate(prep, vStart, vEnd, kw.isZh, KindPassword, label, "l2_paired_password", excluded, out)
				consumed = append(consumed, charSpan{start: pos, end: nextPos})
				pos = nextPos
				continue
			}
		} else if hasColon && nextLine != nil {
			if vStart, vEnd, _, matched := e.parsePairedSpan(prep, nextLine.cStart, nextLine.cEnd, true); matched {
				label := extractSemanticLabel(prep, ln.cStart, pos, kwEnd, kw.isZh)
				e.evalContextCandidate(prep, vStart, vEnd, kw.isZh, KindPassword, label, "l2_paired_password", excluded, out)
				consumed = append(consumed, charSpan{start: pos, end: kwEnd})
			}
		}
		pos = kwEnd
	}
	return consumed
}

func (e *Engine) scanContextLine(prep *preprocessed, ln lineInfo, nextLine *lineInfo, consumed []charSpan, excluded []charSpan, out *[]candidate) {
	pos := ln.cStart
	for pos < ln.cEnd {
		if overlapsAny(consumed, pos, pos+1) {
			pos++
			continue
		}
		kw, kwEnd, ok := matchKeywordAt(prep, pos, ln.cEnd, &e.contextIndex)
		if !ok {
			pos++
			continue
		}
		if overlapsAny(consumed, pos, kwEnd) {
			pos = kwEnd
			continue
		}

		// Boundary check for English keywords: allow compound prefix like db_password or userPassword,
		// but disallow suffix letters like "passwords" or "tokenize".
		if !kw.isZh {
			if kwEnd < ln.cEnd && isIdentChar(prep.normRunes[kwEnd]) {
				pos++
				continue
			}
			// If preceded by a letter without underscore/hyphen and not camelCase boundary, skip
			// (e.g. "bypassword" vs "userPassword" or "db_password").
			if pos > ln.cStart {
				prev := prep.normRunes[pos-1]
				firstKW := prep.normRunes[pos]
				if (prev >= 'a' && prev <= 'z' && firstKW >= 'a' && firstKW <= 'z') || (prev >= '0' && prev <= '9') {
					pos++
					continue
				}
			}
		}

		p := kwEnd
		// Skip optional TS optional property marker '?' (e.g. "password?: string")
		if p < ln.cEnd && prep.normRunes[p] == '?' {
			p++
		}
		p = skipMarkdownWrap(prep, p, ln.cEnd)
		p = skipSpaces(prep, p, ln.cEnd)

		hasColon := false
		hasSep := false
		if p < ln.cEnd {
			r := prep.normRunes[p]
			switch {
			case r == ':':
				hasColon = true
				hasSep = true
				p++
			case r == '=' && (p+1 >= ln.cEnd || prep.normRunes[p+1] != '='):
				hasSep = true
				p++
			case kw.isZh && (r == '是' || r == '为' || r == '為'):
				hasSep = true
				p++
			case kw.isZh && p > kwEnd:
				// Space between Chinese keyword and ASCII token (e.g. "用户名 admin 密码 P@ssw0rd99")
				hasSep = true
			}
		}
		if !hasSep {
			pos = kwEnd
			continue
		}

		p = skipMarkdownWrap(prep, p, ln.cEnd)
		p = skipSpaces(prep, p, ln.cEnd)

		label := extractSemanticLabel(prep, ln.cStart, pos, kwEnd, kw.isZh)

		if p < ln.cEnd {
			vStart, vEnd, nextPos := scanProseValue(prep, p, ln.cEnd)
			if vEnd > vStart {
				e.evalContextCandidate(prep, vStart, vEnd, kw.isZh && kw.isPassword, kw.kind, label, "l2_context_secret", excluded, out)
				pos = nextPos
				continue
			}
		} else if hasColon && nextLine != nil {
			// Next-line value (pasteshield #201 / #202): ONLY after colon-ended label,
			// never after '=' (.env empty assignment is guarded separately).
			if vStart, vEnd, ok := e.scanStandaloneNextLine(prep, *nextLine); ok {
				e.evalContextCandidate(prep, vStart, vEnd, kw.isZh && kw.isPassword, kw.kind, label, "l2_context_secret", excluded, out)
			}
		}
		pos = kwEnd
	}
}

func (e *Engine) scanStandaloneNextLine(prep *preprocessed, nextLine lineInfo) (int, int, bool) {
	p := skipSpaces(prep, nextLine.cStart, nextLine.cEnd)
	end := trimRightSpace(prep, p, nextLine.cEnd)
	if end <= p {
		return 0, 0, false
	}
	first := prep.normRunes[p]
	if first == '#' || first == '>' || first == '-' || first == '*' {
		return 0, 0, false
	}
	// Strip single matching whole-line wrapper (`...`, "...", '...') only when it closes at end-1.
	if isQuoteRune(first) && scanQuotedEnd(prep, p+1, end, first) == end-1 {
		p++
		end--
	}
	if end <= p {
		return 0, 0, false
	}
	// Must be a single token with no whitespace, no CJK, and not another key=val or key:val line.
	colonPos := -1
	for i := p; i < end; i++ {
		r := prep.normRunes[i]
		if r == ' ' || r == '\t' || isCJKChar(r) || isCJKProsePunctuation(prep.origRunes[i]) {
			return 0, 0, false
		}
		if r == ':' && colonPos < 0 {
			colonPos = i
		}
	}
	val := prep.sliceNormChars(p, end)
	if looksLikeKeyValueLine(val) {
		return 0, 0, false
	}
	// Avoid swallowing a next-line "keyword:value" (e.g. "password:s3cr3t!99") as a single token.
	if colonPos > p {
		if _, kwEnd, matched := matchKeywordAt(prep, p, colonPos, &e.contextIndex); matched && kwEnd == colonPos {
			return 0, 0, false
		}
	}
	return p, end, true
}

func looksLikeKeyValueLine(s string) bool {
	if idx := strings.IndexByte(s, '='); idx > 0 {
		lhs := s[:idx]
		allIdent := true
		for i := 0; i < len(lhs); i++ {
			b := lhs[i]
			if !((b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_') {
				allIdent = false
				break
			}
		}
		if allIdent {
			return true
		}
	}
	if strings.HasSuffix(s, ":") {
		return true
	}
	return false
}

func scanProseValue(prep *preprocessed, start, lineEnd int) (vStart, vEnd, nextPos int) {
	if start >= lineEnd {
		return start, start, start
	}
	r0 := prep.normRunes[start]
	// Quoted or backtick-wrapped value: mask inner content only.
	if isQuoteRune(r0) {
		if j := scanQuotedEnd(prep, start+1, lineEnd, r0); j >= 0 {
			return start + 1, j, j + 1
		}
	}

	// Single linear pass: track code-call prefix, balanced (...) / [...] depth (without
	// stopping early when secret text continues after a closing bracket), and per-bracket
	// unmatched open counts so trailing punctuation / unmatched closing brackets are
	// excluded in O(n) via lastKeep (end) without a backward rescan.
	p := start
	end := start
	depth := 0
	var openDelim, closeDelim rune
	callPrefix := true
	var open [4]int // (), [], {}, <>

	for p < lineEnd {
		r := prep.normRunes[p]
		orig := prep.origRunes[p]
		if isCJKChar(r) || isCJKProsePunctuation(orig) {
			break
		}
		if depth == 0 && (r == ' ' || r == '\t') {
			break
		}
		if depth == 0 && (r == '(' || r == '[') && p > start && callPrefix {
			depth = 1
			openDelim = r
			if r == '(' {
				closeDelim = ')'
			} else {
				closeDelim = ']'
			}
		} else if depth > 0 {
			if r == openDelim {
				depth++
			} else if r == closeDelim {
				depth--
			}
		}
		if callPrefix && !isIdentChar(r) && r != '.' && r != ':' {
			callPrefix = false
		}
		trim := false
		switch r {
		case '.', ',', ';', '`', '*', '"', '\'':
			trim = true
		case '(':
			open[0]++
		case '[':
			open[1]++
		case '{':
			open[2]++
		case '<':
			open[3]++
		case ')':
			if open[0] > 0 {
				open[0]--
			} else {
				trim = true
			}
		case ']':
			if open[1] > 0 {
				open[1]--
			} else {
				trim = true
			}
		case '}':
			if open[2] > 0 {
				open[2]--
			} else {
				trim = true
			}
		case '>':
			if open[3] > 0 {
				open[3]--
			} else {
				trim = true
			}
		}
		p++
		if !trim {
			end = p
		}
	}
	return start, end, p
}

func (e *Engine) evalContextCandidate(
	prep *preprocessed,
	cStart, cEnd int,
	isZhPassword bool,
	kind Kind,
	label string,
	baseRuleID string,
	excluded []charSpan,
	out *[]candidate,
) {
	if cEnd <= cStart || overlapsAny(excluded, cStart, cEnd) {
		return
	}
	val := prep.sliceNormChars(cStart, cEnd)
	if containsCJK(val) {
		return
	}
	charLen := cEnd - cStart
	if charLen < e.rules.L2Config.MinValueLength || charLen > e.rules.L2Config.MaxValueLength {
		return
	}

	// Special L3 rule: Chinese password-category label followed by >=6 pure ASCII digits
	// (evaluated before allowlist so 40-digit passwords are not mistakenly treated as Git SHAs).
	if isZhPassword && isAllASCIIDigits(val) {
		maxDigits := e.rules.L3Config.ChinesePasswordMaxDigits
		if charLen >= e.rules.L3Config.ChinesePasswordMinDigits && (maxDigits <= 0 || charLen <= maxDigits) {
			*out = append(*out, candidate{
				ruleID:   "l3_zh_numeric_password",
				layer:    LayerL3,
				kind:     KindPassword,
				label:    label,
				hasLabel: label != "",
				cStart:   cStart,
				cEnd:     cEnd,
				score:    e.ScoreRandomness(val),
			})
		}
		return
	}

	if e.isAllowlistedValue(val) {
		return
	}

	score := e.ScoreRandomness(val)

	if score < e.rules.L3Config.MinScore {
		return
	}

	layer := LayerL2
	ruleID := baseRuleID
	if score < e.rules.L3Config.L2DirectScore {
		layer = LayerL3
		if baseRuleID == "l2_context_secret" {
			ruleID = "l3_context_randomness"
		}
	}

	*out = append(*out, candidate{
		ruleID:   ruleID,
		layer:    layer,
		kind:     kind,
		label:    label,
		hasLabel: label != "",
		cStart:   cStart,
		cEnd:     cEnd,
		score:    score,
	})
}

func extractSemanticLabel(prep *preprocessed, lineStart, kwStart, kwEnd int, isZh bool) string {
	start := kwStart
	if isZh {
		limit := kwStart - 8
		if limit < lineStart {
			limit = lineStart
		}
		for start > limit {
			prev := prep.normRunes[start-1]
			origPrev := prep.origRunes[start-1]
			if isCJKChar(prev) || (prev >= 'A' && prev <= 'Z') || (prev >= 'a' && prev <= 'z') || (prev >= '0' && prev <= '9') {
				if isCJKProsePunctuation(origPrev) {
					break
				}
				start--
			} else {
				break
			}
		}
	} else {
		limit := kwStart - 32
		if limit < lineStart {
			limit = lineStart
		}
		for start > limit {
			prev := prep.normRunes[start-1]
			if isIdentChar(prev) || prev == '-' {
				start--
			} else {
				break
			}
		}
	}
	return strings.TrimSpace(prep.sliceNormChars(start, kwEnd))
}

func matchKeywordAt(prep *preprocessed, pos, lineEnd int, idx *kwIndex) (kwEntry, int, bool) {
	list := idx.lookup(prep.normRunes[pos])
	if len(list) == 0 {
		return kwEntry{}, pos, false
	}
	rem := lineEnd - pos
	for _, kw := range list {
		kLen := len(kw.runes)
		if kLen > rem {
			continue
		}
		matched := true
		for i := 1; i < kLen; i++ {
			r := prep.normRunes[pos+i]
			if !kw.isZh {
				if r >= 'A' && r <= 'Z' {
					r = r + ('a' - 'A')
				}
				if kw.runes[i] == '_' && (r == '-' || r == ' ') {
					r = '_'
				}
			}
			if r != kw.runes[i] {
				matched = false
				break
			}
		}
		if matched {
			return kw, pos + kLen, true
		}
	}
	return kwEntry{}, pos, false
}

func skipMarkdownWrap(prep *preprocessed, pos, end int) int {
	for pos < end {
		r := prep.normRunes[pos]
		if r == '*' || r == '_' || r == '`' {
			pos++
		} else {
			break
		}
	}
	return pos
}

func skipSpaces(prep *preprocessed, pos, end int) int {
	for pos < end && (prep.normRunes[pos] == ' ' || prep.normRunes[pos] == '\t') {
		pos++
	}
	return pos
}

func trimRightSpace(prep *preprocessed, start, end int) int {
	for end > start && (prep.normRunes[end-1] == ' ' || prep.normRunes[end-1] == '\t' || prep.normRunes[end-1] == '\r') {
		end--
	}
	return end
}

func isIdentChar(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_'
}

func layerRank(l Layer) int {
	switch l {
	case LayerL1:
		return 3
	case LayerL2:
		return 2
	case LayerL3:
		return 1
	default:
		return 0
	}
}

func (e *Engine) resolveCandidates(prep *preprocessed, candidates []candidate) []Match {
	// If an L1 match and an L2/L3 match cover the exact same span, let L1 inherit
	// the richer semantic context label (e.g. OPENAI_API_KEY).
	exactLabels := make(map[[2]int]string, len(candidates))
	for _, c := range candidates {
		if c.hasLabel && c.label != "" {
			key := [2]int{c.cStart, c.cEnd}
			if _, exists := exactLabels[key]; !exists {
				exactLabels[key] = c.label
			}
		}
	}

	sort.SliceStable(candidates, func(i, j int) bool {
		lenI := candidates[i].cEnd - candidates[i].cStart
		lenJ := candidates[j].cEnd - candidates[j].cStart
		if lenI != lenJ {
			return lenI > lenJ // longest match wins
		}
		ri := layerRank(candidates[i].layer)
		rj := layerRank(candidates[j].layer)
		if ri != rj {
			return ri > rj // L1 > L2 > L3
		}
		if candidates[i].cStart != candidates[j].cStart {
			return candidates[i].cStart < candidates[j].cStart
		}
		return candidates[i].ruleID < candidates[j].ruleID
	})

	kept := make([]candidate, 0, len(candidates))
	for _, c := range candidates {
		if len(kept) >= e.rules.Limits.MaxMatches {
			break
		}
		conflict := false
		for _, k := range kept {
			if c.cStart < k.cEnd && c.cEnd > k.cStart {
				conflict = true
				break
			}
		}
		if conflict {
			continue
		}
		if !c.hasLabel {
			if ctxLabel, ok := exactLabels[[2]int{c.cStart, c.cEnd}]; ok {
				c.label = ctxLabel
			}
		}
		kept = append(kept, c)
	}

	sort.Slice(kept, func(i, j int) bool {
		return kept[i].cStart < kept[j].cStart
	})

	matches := make([]Match, 0, len(kept))
	for _, c := range kept {
		bStart, bEnd, uStart, uEnd := prep.mapToOriginal(c.cStart, c.cEnd)
		matches = append(matches, Match{
			RuleID:     c.ruleID,
			Layer:      c.layer,
			Kind:       c.kind,
			Label:      c.label,
			Value:      prep.raw[bStart:bEnd],
			Start:      bStart,
			End:        bEnd,
			UTF16Start: uStart,
			UTF16End:   uEnd,
			Score:      c.score,
		})
	}
	return matches
}
