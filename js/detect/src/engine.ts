import {
  type Preprocessed,
  containsCJK,
  isCJKChar,
  isCJKProsePunctuation,
  isIdentChar,
  isTokenBoundaryChar,
  preprocess,
  sliceNormChars,
  utf8ByteOffsetAtUTF16,
} from "./nfkc.js";
import { defaultRules } from "./rules.js";
import { computeRandomnessScore } from "./score.js";
import type {
  DetectEngine,
  Kind,
  L1Rule,
  Layer,
  ManualRangeOptions,
  Match,
  Replacement,
  RewriteOptions,
  RewriteResult,
  RuleSet,
} from "./types.js";

interface CompiledL1 {
  _rule: L1Rule;
  _re: RegExp | null;
  _ex: Set<string>;
}

interface KWEntry {
  _codes: number[];
  _zh: boolean;
  _pw: boolean;
  _kind: Kind;
}

interface KWIndex {
  _ascii: (KWEntry[] | undefined)[];
  _other: Map<number, KWEntry[]>;
}

type Span = [number, number];

interface Candidate {
  _id: string;
  _layer: Layer;
  _kind: Kind;
  _label: string;
  _hasLabel: boolean;
  _s: number;
  _e: number;
  _score: number;
}

export const defaultPlaceholder = (handle: string): string => `[secret $${handle}]`;

function buildKWIndex(entries: KWEntry[]): KWIndex {
  const _ascii: (KWEntry[] | undefined)[] = new Array(128);
  const _other = new Map<number, KWEntry[]>();
  for (const kw of entries) {
    const r0 = kw._codes[0];
    if (r0 === undefined) continue;
    if (r0 < 128) {
      (_ascii[r0] ??= []).push(kw);
      if (r0 >= 97 && r0 <= 122) (_ascii[r0 - 32] ??= []).push(kw);
    } else {
      let arr = _other.get(r0);
      if (!arr) _other.set(r0, (arr = []));
      arr.push(kw);
    }
  }
  return { _ascii, _other };
}

function matchKeywordAt(prep: Preprocessed, pos: number, end: number, idx: KWIndex): [KWEntry, number] | null {
  const nc = prep._nc;
  const cp0 = nc[pos];
  const list = cp0 < 128 ? idx._ascii[cp0] : idx._other.get(cp0);
  if (!list) return null;
  const rem = end - pos;
  for (let k = 0; k < list.length; k++) {
    const kw = list[k];
    const codes = kw._codes;
    const kLen = codes.length;
    if (kLen > rem) continue;
    let ok = true;
    for (let i = 1; i < kLen; i++) {
      let r = nc[pos + i];
      if (!kw._zh) {
        if (r >= 65 && r <= 90) r += 32;
        if (codes[i] === 95 && (r === 45 || r === 32)) r = 95;
      }
      if (r !== codes[i]) {
        ok = false;
        break;
      }
    }
    if (ok) return [kw, pos + kLen];
  }
  return null;
}

const overlapsAny = (spans: Span[], s: number, e: number): boolean =>
  spans.some((x) => s < x[1] && e > x[0]);

const skipWrap = (nc: Int32Array, p: number, e: number): number => {
  while (p < e && (nc[p] === 42 || nc[p] === 95 || nc[p] === 96)) p++;
  return p;
};

const skipSp = (nc: Int32Array, p: number, e: number): number => {
  while (p < e && (nc[p] === 32 || nc[p] === 9)) p++;
  return p;
};

const trimRightSp = (nc: Int32Array, s: number, e: number): number => {
  while (e > s && (nc[e - 1] === 32 || nc[e - 1] === 9 || nc[e - 1] === 13)) e--;
  return e;
};

function scanProseValue(prep: Preprocessed, start: number, lineEnd: number): [number, number, number] {
  if (start >= lineEnd) return [start, start, start];
  const nc = prep._nc;
  const r0 = nc[start];
  if (r0 === 34 || r0 === 39 || r0 === 96) {
    for (let j = start + 1; j < lineEnd; j++) {
      if (nc[j] === 92 && j + 1 < lineEnd) j++;
      else if (nc[j] === r0) return [start + 1, j, j + 1];
    }
  }

  const isCallPrefix = (pos: number) => {
    for (let i = start; i < pos; i++) {
      if (!isIdentChar(nc[i]) && nc[i] !== 46 && nc[i] !== 58) return false;
    }
    return true;
  };

  let p = start;
  let pDepth = 0;
  let bDepth = 0;
  while (p < lineEnd) {
    const r = nc[p];
    if (isCJKChar(r) || isCJKProsePunctuation(prep._oc[p])) break;
    if (!pDepth && !bDepth && (r === 32 || r === 9)) break;
    if (r === 40 && p > start && isCallPrefix(p)) pDepth++;
    else if (r === 41 && pDepth > 0) {
      p++;
      if (--pDepth === 0) break;
      continue;
    } else if (r === 91 && p > start && isCallPrefix(p)) bDepth++;
    else if (r === 93 && bDepth > 0) {
      p++;
      if (--bDepth === 0) break;
      continue;
    }
    p++;
  }

  let end = p;
  const balanced = (o: number, c: number) => {
    let d = 0;
    for (let i = start; i < end; i++) d += nc[i] === o ? 1 : nc[i] === c ? -1 : 0;
    return d >= 0;
  };
  while (end > start) {
    const last = nc[end - 1];
    if (
      last === 46 || last === 44 || last === 59 || last === 96 || last === 42 || last === 34 || last === 39 ||
      (last === 41 && !balanced(40, 41)) ||
      (last === 93 && !balanced(91, 93)) ||
      (last === 125 && !balanced(123, 125)) ||
      (last === 62 && !balanced(60, 62))
    ) end--;
    else break;
  }
  return [start, end, p];
}

function extractLabel(prep: Preprocessed, lineStart: number, kwStart: number, kwEnd: number, isZh: boolean): string {
  const nc = prep._nc;
  let s = kwStart;
  const limit = Math.max(lineStart, kwStart - (isZh ? 8 : 32));
  while (s > limit) {
    const prev = nc[s - 1];
    if (isZh) {
      if ((isCJKChar(prev) || (prev !== 95 && isIdentChar(prev))) && !isCJKProsePunctuation(prep._oc[s - 1])) s--;
      else break;
    } else if (isIdentChar(prev) || prev === 45) s--;
    else break;
  }
  return sliceNormChars(prep, s, kwEnd).trim();
}

export function createEngine(rules: RuleSet = defaultRules): DetectEngine {
  const { limits, l2_config: l2, l3_config: l3, allowlist } = rules;
  const zwSet = new Set(rules.preprocessing.zero_width_chars.map((h) => parseInt(h, 16)));
  const bigrams = new Set(l3.common_english_bigrams.toLowerCase().split(/\s+/).filter(Boolean));
  const allowExact = new Set(
    [...allowlist.exact_values, ...allowlist.type_annotations, ...allowlist.algorithm_values].map((s) => s.toLowerCase()),
  );
  const allowRes = allowlist.value_patterns.map((p) => new RegExp(p));
  const exclRes = allowlist.exclusion_span_patterns.map((p) => [p, new RegExp(p, "g")] as const);
  const l1Rules: CompiledL1[] = rules.l1_rules.map((r) => ({
    _rule: r,
    _re: r.match_mode === "regex" && r.pattern ? new RegExp(r.pattern, "gd") : null,
    _ex: new Set(r.exclude_exact ?? []),
  }));
  const envKWs = l2.env_key_keywords.map((s) => s.toUpperCase());
  const envIgnore = l2.env_key_ignore_suffixes.map((s) => s.toUpperCase());

  const makeEntries = (words: string[], _zh: boolean, _pw: boolean, _kind: Kind): KWEntry[] =>
    words.map((w) => ({ _codes: Array.from(_zh ? w : w.toLowerCase(), (ch) => ch.codePointAt(0)!), _zh, _pw, _kind }));

  const pairedIndex = buildKWIndex(
    [...makeEntries(l2.paired_keywords_zh, true, true, "password"), ...makeEntries(l2.paired_keywords_en, false, true, "password")].sort(
      (a, b) => b._codes.length - a._codes.length,
    ),
  );
  const contextIndex = buildKWIndex(
    [
      ...makeEntries(l2.password_keywords_zh, true, true, "password"),
      ...makeEntries(l2.secret_keywords_zh, true, false, "api_key"),
      ...makeEntries(l2.password_keywords_en, false, true, "password"),
      ...makeEntries(l2.secret_keywords_en, false, false, "api_key"),
    ].sort((a, b) => b._codes.length - a._codes.length),
  );

  const scoreRandomness = (value: string): number => computeRandomnessScore(value, bigrams, l3.min_unique_chars);

  const isAllowlisted = (val: string): boolean => {
    const t = val.trim();
    if (!t) return true;
    const low = t.toLowerCase();
    return allowExact.has(low) || allowExact.has(low.replaceAll("-", "_")) || allowRes.some((re) => re.test(t));
  };

  const isSensitiveEnvKey = (key: string): boolean => {
    const u = key.toUpperCase();
    if (envIgnore.some((suf) => u.endsWith(suf))) return false;
    if (envKWs.some((kw) => kw.includes("_") && u.includes(kw))) return true;
    return u.split("_").some((seg) => seg && envKWs.some((kw) => !kw.includes("_") && (seg === kw || (kw.length >= 5 && seg.endsWith(kw)))));
  };

  const evalCandidate = (
    prep: Preprocessed,
    cStart: number,
    cEnd: number,
    isZhPw: boolean,
    kind: Kind,
    label: string,
    baseId: string,
    excluded: Span[],
    out: Candidate[],
  ): void => {
    if (cEnd <= cStart || overlapsAny(excluded, cStart, cEnd)) return;
    const val = sliceNormChars(prep, cStart, cEnd);
    const len = cEnd - cStart;
    if (len < l2.min_value_length || len > l2.max_value_length || containsCJK(val) || isAllowlisted(val)) return;

    const score = scoreRandomness(val);
    if (isZhPw && /^[0-9]+$/.test(val)) {
      if (len >= l3.chinese_password_min_digits && len <= l3.chinese_password_max_digits) {
        out.push({ _id: "l3_zh_numeric_password", _layer: "L3", _kind: "password", _label: label, _hasLabel: !!label, _s: cStart, _e: cEnd, _score: score });
      }
      return;
    }
    if (score < l3.min_score) return;
    const direct = score >= l3.l2_direct_score;
    out.push({
      _id: direct || baseId !== "l2_context_secret" ? baseId : "l3_context_randomness",
      _layer: direct ? "L2" : "L3",
      _kind: kind,
      _label: label,
      _hasLabel: !!label,
      _s: cStart,
      _e: cEnd,
      _score: score,
    });
  };

  const scan = (input: string): Match[] => {
    if (!input) return [];
    const prep = preprocess(input, limits.max_input_bytes, zwSet);
    if (!prep._len) return [];

    // Exclusion spans (Data URI, tool_call_id)
    const excluded: Span[] = [];
    const norm = prep._norm;
    const hasB64 = norm.includes(";base64,");
    const hasTid = norm.includes('_id"');
    if (hasB64 || hasTid) {
      for (const [src, re] of exclRes) {
        if ((src.includes(";base64,") && !hasB64) || (src.includes("tool_call_id") && !hasTid)) continue;
        re.lastIndex = 0;
        for (let m: RegExpExecArray | null; (m = re.exec(norm)); ) {
          excluded.push([prep._u2c[m.index], prep._u2c[m.index + m[0].length]]);
          if (!m[0].length) re.lastIndex++;
        }
      }
    }

    const candidates: Candidate[] = [];
    const nc = prep._nc;

    // L1 rules
    for (const cr of l1Rules) {
      if (candidates.length >= limits.max_matches) break;
      const rule = cr._rule;
      if (rule.literal_hint && !norm.includes(rule.literal_hint)) continue;
      if (rule.literal_hints?.some((h) => !norm.includes(h))) continue;

      if (rule.match_mode === "pem") {
        if (!norm.includes("-----END ")) continue;
        let pos = 0;
        let nextEnd = -1;
        while (pos < norm.length) {
          const start = norm.indexOf("-----BEGIN ", pos);
          if (start < 0) break;
          const le = norm.indexOf("\n", start);
          const hEnd = le >= 0 ? le : norm.length;
          if (!norm.slice(start, hEnd).replace(/\r+$/, "").endsWith("PRIVATE KEY-----")) {
            pos = start + 11;
            continue;
          }
          if (nextEnd < hEnd) {
            nextEnd = norm.indexOf("-----END ", hEnd);
            if (nextEnd < 0) break;
          }
          const searchEnd = Math.min(norm.length, start + limits.max_pem_length);
          if (nextEnd >= searchEnd) {
            pos = hEnd;
            continue;
          }
          const fle = norm.indexOf("\n", nextEnd);
          const fEnd = fle >= 0 && fle <= searchEnd ? fle : searchEnd;
          const footer = norm.slice(nextEnd, fEnd).replace(/\r+$/, "");
          if (!footer.endsWith("PRIVATE KEY-----")) {
            pos = nextEnd + 9;
            continue;
          }
          const actualEnd = nextEnd + footer.length;
          const cS = prep._u2c[start];
          const cE = prep._u2c[actualEnd];
          if (!overlapsAny(excluded, cS, cE)) {
            candidates.push({ _id: rule.id, _layer: "L1", _kind: rule.kind, _label: rule.default_label, _hasLabel: false, _s: cS, _e: cE, _score: 1 });
          }
          pos = actualEnd;
        }
        continue;
      }

      const re = cr._re;
      if (!re) continue;
      re.lastIndex = 0;
      for (;;) {
        const match: RegExpExecArray | null = re.exec(norm);
        if (!match || candidates.length >= limits.max_matches) break;
        const grp = rule.capture_group ?? 0;
        const span: [number, number] | undefined = match.indices?.[grp];
        if (!span || span[0] < 0 || span[1] <= span[0]) {
          if (!match[0].length) re.lastIndex++;
          continue;
        }
        const cS = prep._u2c[span[0]];
        const cE = prep._u2c[span[1]];
        if (overlapsAny(excluded, cS, cE)) continue;
        if (rule.boundary_mode === "token") {
          if ((cS > 0 && !isTokenBoundaryChar(nc[cS - 1])) || (cE < prep._len && !isTokenBoundaryChar(nc[cE]))) continue;
        }
        const val = norm.slice(span[0], span[1]);
        if (
          (rule.min_len && val.length < rule.min_len) ||
          (rule.max_len && val.length > rule.max_len) ||
          (rule.require_digit && !/[0-9]/.test(val)) ||
          (rule.require_alpha && !/[A-Za-z]/.test(val)) ||
          cr._ex.has(val) ||
          rule.exclude_suffixes?.some((suf) => val.endsWith(suf)) ||
          (grp > 0 && isAllowlisted(val))
        ) continue;
        candidates.push({ _id: rule.id, _layer: "L1", _kind: rule.kind, _label: rule.default_label, _hasLabel: false, _s: cS, _e: cE, _score: 1 });
      }
    }

    // Split lines
    const lines: Span[] = [];
    let lStart = 0;
    for (let i = 0; i < prep._len; i++) {
      if (nc[i] === 10) {
        lines.push([lStart, i > lStart && nc[i - 1] === 13 ? i - 1 : i]);
        lStart = i + 1;
      }
    }
    lines.push([lStart, prep._len > lStart && nc[prep._len - 1] === 13 ? prep._len - 1 : prep._len]);

    // L2 / L3 line scan
    for (let i = 0; i < lines.length && candidates.length < limits.max_matches; i++) {
      const [ls, le] = lines[i];
      if (le <= ls || le - ls > limits.max_line_length) continue;
      if (excluded.some((x) => x[0] <= ls && x[1] >= le)) continue;

      // 4A: .env KEY=VALUE
      let handledEnv = false;
      let p = skipSp(nc, ls, le);
      if (p < le && nc[p] !== 35) {
        if (p + 7 <= le && sliceNormChars(prep, p, p + 6) === "export" && (nc[p + 6] === 32 || nc[p + 6] === 9)) {
          p = skipSp(nc, p + 6, le);
        }
        const kS = p;
        const f = p < le ? nc[p] : 0;
        if ((f >= 65 && f <= 90) || (f >= 97 && f <= 122) || f === 95) {
          while (++p < le && isIdentChar(nc[p]));
          const kE = p;
          p = skipSp(nc, p, le);
          if (p < le && nc[p] === 61 && (p + 1 >= le || nc[p + 1] !== 61)) {
            const key = sliceNormChars(prep, kS, kE);
            if (isSensitiveEnvKey(key)) {
              handledEnv = true;
              p = skipSp(nc, p + 1, le);
              if (p < le) {
                let vS = p;
                let vE = -1;
                const q = nc[p];
                if (q === 34 || q === 39) {
                  vS = p + 1;
                  for (let j = vS; j < le; j++) {
                    if (nc[j] === 92 && j + 1 < le) j++;
                    else if (nc[j] === q) {
                      vE = j;
                      break;
                    }
                  }
                  if (vE < 0) vE = trimRightSp(nc, vS, le);
                } else {
                  vE = trimRightSp(nc, vS, le);
                  if (nc[vS] === 35 && (vS + 1 === vE || nc[vS + 1] === 32 || nc[vS + 1] === 9)) vE = vS;
                }
                if (vE > vS) evalCandidate(prep, vS, vE, false, "env", key, "l2_env_assignment", excluded, candidates);
              }
            }
          }
        }
      }
      if (handledEnv) continue;

      // 4B: Paired credentials
      const consumed: Span[] = [];
      for (let pos = ls; pos < le; ) {
        const hit = matchKeywordAt(prep, pos, le, pairedIndex);
        if (!hit) {
          pos++;
          continue;
        }
        const [kw, kwEnd] = hit;
        if (!kw._zh && ((pos > ls && isIdentChar(nc[pos - 1])) || (kwEnd < le && isIdentChar(nc[kwEnd])))) {
          pos++;
          continue;
        }
        let q = skipWrap(nc, kwEnd, le);
        if (q >= le || (nc[q] !== 58 && nc[q] !== 61 && nc[q] !== 32 && nc[q] !== 9)) {
          pos = kwEnd;
          continue;
        }
        if (nc[q] === 58 || nc[q] === 61) q = skipWrap(nc, q + 1, le);
        q = skipSp(nc, q, le);
        if (q < le && nc[q] === 96) q++;
        const uS = q;
        while (q < le && nc[q] !== 32 && nc[q] !== 9 && nc[q] !== 47 && nc[q] !== 58 && nc[q] !== 44 && nc[q] !== 59 && !isCJKProsePunctuation(prep._oc[q])) q++;
        const user = q > uS ? sliceNormChars(prep, uS, q).toLowerCase() : "";
        if (!user || ((user === "http" || user === "https" || user === "ftp") && q + 2 < le && sliceNormChars(prep, q, q + 3) === "://")) {
          pos = kwEnd;
          continue;
        }
        q = skipSp(nc, q, le);
        if (q >= le || (nc[q] !== 47 && nc[q] !== 58 && nc[q] !== 44 && nc[q] !== 59)) {
          pos = kwEnd;
          continue;
        }
        q = skipSp(nc, q + 1, le);
        const [vS, vE, nextPos] = scanProseValue(prep, q, le);
        if (vE > vS) {
          evalCandidate(prep, vS, vE, kw._zh, "password", extractLabel(prep, ls, pos, kwEnd, kw._zh), "l2_paired_password", excluded, candidates);
          consumed.push([pos, nextPos]);
          pos = nextPos;
        } else pos = kwEnd;
      }

      // 4C: Context keywords (inline + next-line)
      for (let pos = ls; pos < le; ) {
        if (consumed.length && overlapsAny(consumed, pos, pos + 1)) {
          pos++;
          continue;
        }
        const hit = matchKeywordAt(prep, pos, le, contextIndex);
        if (!hit) {
          pos++;
          continue;
        }
        const [kw, kwEnd] = hit;
        if (consumed.length && overlapsAny(consumed, pos, kwEnd)) {
          pos = kwEnd;
          continue;
        }
        if (!kw._zh) {
          const prev = pos > ls ? nc[pos - 1] : 0;
          const firstKW = nc[pos];
          if (
            (kwEnd < le && isIdentChar(nc[kwEnd])) ||
            (prev >= 97 && prev <= 122 && firstKW >= 97 && firstKW <= 122) ||
            (prev >= 48 && prev <= 57)
          ) {
            pos++;
            continue;
          }
        }
        let q = kwEnd;
        if (q < le && nc[q] === 63) q++;
        q = skipSp(nc, skipWrap(nc, q, le), le);
        let hasColon = false;
        let hasSep = false;
        if (q < le) {
          const r = nc[q];
          if (r === 58) {
            hasColon = hasSep = true;
            q++;
          } else if (r === 61 && (q + 1 >= le || nc[q + 1] !== 61)) {
            hasSep = true;
            q++;
          } else if (kw._zh && (r === 0x662f || r === 0x4e3a || r === 0x70ba)) {
            hasSep = true;
            q++;
          } else if (kw._zh && q > kwEnd) {
            hasSep = true;
          }
        }
        if (!hasSep) {
          pos = kwEnd;
          continue;
        }
        q = skipSp(nc, skipWrap(nc, q, le), le);
        const label = extractLabel(prep, ls, pos, kwEnd, kw._zh);

        if (q < le) {
          const [vS, vE, nextPos] = scanProseValue(prep, q, le);
          if (vE > vS) {
            evalCandidate(prep, vS, vE, kw._zh && kw._pw, kw._kind, label, "l2_context_secret", excluded, candidates);
            pos = nextPos;
            continue;
          }
        } else if (hasColon && i + 1 < lines.length) {
          const nl = lines[i + 1];
          let ns = skipSp(nc, nl[0], nl[1]);
          let ne = trimRightSp(nc, ns, nl[1]);
          if (ne > ns) {
            const c0 = nc[ns];
            if (c0 !== 35 && c0 !== 62 && c0 !== 45 && c0 !== 42) {
              if ((c0 === 96 || c0 === 34 || c0 === 39) && ne - ns >= 2 && nc[ne - 1] === c0) {
                ns++;
                ne--;
              }
              let valid = ne > ns;
              for (let j = ns; valid && j < ne; j++) {
                if (nc[j] === 32 || nc[j] === 9 || isCJKChar(nc[j]) || isCJKProsePunctuation(prep._oc[j])) valid = false;
              }
              if (valid) {
                const v = sliceNormChars(prep, ns, ne);
                if (!/^[A-Za-z0-9_]+=/.test(v) && !v.endsWith(":")) {
                  evalCandidate(prep, ns, ne, kw._zh && kw._pw, kw._kind, label, "l2_context_secret", excluded, candidates);
                }
              }
            }
          }
        }
        pos = kwEnd;
      }
    }

    if (!candidates.length) return [];

    const exactLabels = new Map<string, string>();
    for (const c of candidates) {
      if (c._hasLabel && c._label) {
        const k = `${c._s}:${c._e}`;
        if (!exactLabels.has(k)) exactLabels.set(k, c._label);
      }
    }

    const rank = (l: Layer) => (l === "L1" ? 3 : l === "L2" ? 2 : 1);
    candidates.sort(
      (a, b) =>
        b._e - b._s - (a._e - a._s) ||
        rank(b._layer) - rank(a._layer) ||
        a._s - b._s ||
        (a._id < b._id ? -1 : a._id > b._id ? 1 : 0),
    );

    const kept: Candidate[] = [];
    for (const c of candidates) {
      if (kept.length >= limits.max_matches) break;
      if (kept.some((k) => c._s < k._e && c._e > k._s)) continue;
      if (!c._hasLabel) c._label = exactLabels.get(`${c._s}:${c._e}`) ?? c._label;
      kept.push(c);
    }

    kept.sort((a, b) => a._s - b._s);

    return kept.map((c) => {
      const start = prep._us[c._s];
      const end = prep._ue[c._e - 1];
      return {
        ruleId: c._id,
        layer: c._layer,
        kind: c._kind,
        label: c._label,
        value: prep._raw.slice(start, end),
        start,
        end,
        byteStart: prep._bs[c._s],
        byteEnd: prep._be[c._e - 1],
        score: c._score,
      };
    });
  };

  const rewrite = (input: string, options: RewriteOptions = {}): RewriteResult => {
    const matches = scan(input);
    if (!matches.length) return { original: input, rewritten: input, matches: [], replacements: [] };
    const startIdx = options.startIndex && options.startIndex > 0 ? options.startIndex : 1;
    const phFn = options.placeholder ?? defaultPlaceholder;
    let rewritten = "";
    let cursor = 0;
    const replacements: Replacement[] = [];
    for (let i = 0; i < matches.length; i++) {
      const m = matches[i];
      const handle = options.handles?.[i] || `T${startIdx + i}`;
      const placeholder = phFn(handle, m);
      rewritten += input.slice(cursor, m.start) + placeholder;
      cursor = m.end;
      replacements.push({ handle, placeholder, match: m });
    }
    return { original: input, rewritten: rewritten + input.slice(cursor), matches, replacements };
  };

  const rewriteRange = (input: string, start: number, end: number, options: ManualRangeOptions = {}): RewriteResult => {
    if (!Number.isInteger(start) || !Number.isInteger(end) || start < 0 || end > input.length || start >= end) {
      throw new RangeError(`invalid UTF-16 range [${start}, ${end})`);
    }
    const handle = options.handle || "T1";
    const value = input.slice(start, end);
    const byteStart = utf8ByteOffsetAtUTF16(input, start);
    const match: Match = {
      ruleId: "manual_selection",
      layer: "L2",
      kind: options.kind || "generic",
      label: options.label || "Manual secret",
      value,
      start,
      end,
      byteStart,
      byteEnd: byteStart + utf8ByteOffsetAtUTF16(value, value.length),
      score: 1,
    };
    const placeholder = (options.placeholder ?? defaultPlaceholder)(handle, match);
    return {
      original: input,
      rewritten: input.slice(0, start) + placeholder + input.slice(end),
      matches: [match],
      replacements: [{ handle, placeholder, match }],
    };
  };

  return { rules, scan, rewrite, rewriteRange, scoreRandomness };
}

let cachedDefault: DetectEngine | null = null;
export const getDefaultEngine = (): DetectEngine => (cachedDefault ??= createEngine(defaultRules));
export const scan = (input: string): Match[] => getDefaultEngine().scan(input);
export const rewrite = (input: string, options?: RewriteOptions): RewriteResult => getDefaultEngine().rewrite(input, options);
export const rewriteRange = (input: string, start: number, end: number, options?: ManualRangeOptions): RewriteResult =>
  getDefaultEngine().rewriteRange(input, start, end, options);
export const scoreRandomness = (value: string): number => getDefaultEngine().scoreRandomness(value);
