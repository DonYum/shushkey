import {
  charClass,
  containsCJK,
  isCJKChar,
  isCJKProsePunctuation,
  isIdentChar,
  isValidUTF16Range,
  low,
  preprocess,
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

type KWMeta = [zh: boolean, pw: boolean];
type Span = [number, number];
type Candidate = [id: string, layer: Layer, kind: Kind, label: string, s: number, e: number, score: number];

const mkMatch = (
  ruleId: string,
  layer: Layer,
  kind: Kind,
  label: string,
  raw: string,
  start: number,
  end: number,
  byteStart: number,
  byteEnd: number,
  score: number,
): Match => ({ ruleId, layer, kind, label, value: raw.slice(start, end), start, end, byteStart, byteEnd, score });

export const defaultPlaceholder = (handle: string): string => `[凭据 $${handle}]`;

export function rewriteMatches(input: string, matches: Match[], options: RewriteOptions = {}): RewriteResult {
  const ordered = [...matches].sort((a, b) => a.start - b.start);
  const startIdx = options.startIndex! > 0 ? options.startIndex! : 1;
  const phFn = options.placeholder ?? defaultPlaceholder;
  let rewritten = "";
  let cursor = 0;
  const kept: Match[] = [];
  const replacements: Replacement[] = [];
  for (const m of ordered) {
    if (m.start < cursor || m.start >= m.end || m.end > input.length) continue;
    const handle = options.handles?.[kept.length] || `T${startIdx + kept.length}`;
    const placeholder = phFn(handle, m);
    rewritten += input.slice(cursor, m.start) + placeholder;
    cursor = m.end;
    kept.push(m);
    replacements.push({ handle, placeholder, match: m });
  }
  return { original: input, rewritten: rewritten + input.slice(cursor), matches: kept, replacements };
}

const normKW = (s: string) => low(s).replace(/[- ]/g, "_");
const getKW = (m: Map<string, KWMeta>, s: string) => m.get(normKW(s));

function compileKW(groups: Array<[string[], boolean, boolean]>): [RegExp, Map<string, KWMeta>] {
  const meta = new Map<string, KWMeta>();
  const pats: string[] = [];
  for (const [words, zh, pw] of groups)
    for (const w of words) {
      meta.set(normKW(w), [zh, pw]);
      const esc = w.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      pats.push(zh ? esc : esc.replaceAll("_", "[_ -]"));
    }
  return [new RegExp(pats.sort((a, b) => b.length - a.length).join("|") || "(?!)", "gi"), meta];
}

const isSp = (c: number) => c === 32 || c === 9;
const isQuote = (c: number) => c === 34 || c === 39 || c === 96;
const isPairSep = (c: number) => c === 47 || c === 58 || c === 44 || c === 59;
const ov = (spans: Span[], s: number, e: number) => spans.some((x) => s < x[1] && e > x[0]);

export function createEngine(rules: RuleSet = defaultRules): DetectEngine {
  const { limits: lim, l2_config: l2, l3_config: l3, allowlist } = rules;
  const zwSet = new Set(rules.preprocessing.zero_width_chars.map((h) => parseInt(h, 16)));
  const bigrams = new Set(low(l3.common_english_bigrams).split(/\s+/).filter(Boolean));
  const allowExact = new Set([...allowlist.exact_values, ...allowlist.type_annotations, ...allowlist.algorithm_values].map(low));
  const mkRe = (p: string, f?: string) => new RegExp(p, f);
  const allowRes = allowlist.value_patterns.map((p) => mkRe(p));
  const exclRes = allowlist.exclusion_span_patterns.map((p) => [p.includes(";") ? ";base64," : '_id"', mkRe(p, "g")] as const);
  const l1Rules: Array<[L1Rule, RegExp | null, string[]]> = rules.l1_rules.map((r) => [
    r,
    r.pattern ? mkRe(r.pattern, "gd") : null,
    (r.literal_hints ?? []).concat(r.literal_hint || []),
  ]);
  const envKWs = l2.env_key_keywords.map(low);
  const envIgnore = l2.env_key_ignore_suffixes.map(low);

  const [pairedRe, pairedMeta] = compileKW([
    [l2.paired_keywords_zh, true, true],
    [l2.paired_keywords_en, false, true],
  ]);
  const [ctxRe, ctxMeta] = compileKW([
    [l2.password_keywords_zh, true, true],
    [l2.secret_keywords_zh, true, false],
    [l2.password_keywords_en, false, true],
    [l2.secret_keywords_en, false, false],
  ]);

  const scoreRandomness = (value: string): number => computeRandomnessScore(value, bigrams, l3.min_unique_chars);

  const isAllow = (val: string) => {
    const t = val.trim();
    const l = low(t);
    return !t || allowExact.has(l) || allowExact.has(l.replaceAll("-", "_")) || allowRes.some((re) => re.test(t));
  };

  const isEnvKey = (key: string) => {
    const u = low(key);
    return (
      !envIgnore.some((s) => u.endsWith(s)) &&
      envKWs.some((k) => (k.includes("_") ? u.includes(k) : u.split("_").some((g) => g === k || (k.length >= 5 && g.endsWith(k)))))
    );
  };

  const scan = (input: string): Match[] => {
    if (!input) return [];
    const prep = preprocess(input, lim.max_input_bytes, zwSet);
    const { _norm: norm, _oc: oc } = prep;
    const nLen = norm.length;
    if (!nLen) return [];

    const cc = (i: number) => norm.charCodeAt(i);
    const sl = (s: number, e: number) => norm.slice(s, e);
    const skipSp = (p: number, e: number) => {
      while (p < e && isSp(cc(p))) p++;
      return p;
    };
    const skipWrap = (p: number, e: number) => {
      while (p < e && "*_`".includes(norm[p])) p++;
      return p;
    };
    const trimR = (s: number, e: number) => {
      while (e > s && (isSp(cc(e - 1)) || cc(e - 1) === 13)) e--;
      return e;
    };
    const scanQ = (s: number, e: number, q: number) => {
      for (let j = s; j < e; j++) if (cc(j) === 92 && j + 1 < e) j++; else if (cc(j) === q) return j;
      return -1;
    };
    const cjkStop = (i: number) => isCJKChar(cc(i)) || isCJKProsePunctuation(oc[i]);

    const excluded: Span[] = [];
    for (const [hint, re] of exclRes) {
      if (norm.includes(hint)) for (const m of norm.matchAll(re)) excluded.push([m.index!, m.index! + m[0].length]);
    }

    const CTX = "l2_context_secret";
    const maxM = lim.max_matches;
    const maxD = l3.chinese_password_max_digits;
    const cands: Candidate[] = [];
    const push = (id: string, layer: Layer, kind: Kind, label: string, s: number, e: number, sc = 1) =>
      cands.push([id, layer, kind, label, s, e, sc]);

    const evalCand = (s: number, e: number, isZhPw: boolean, kind: Kind, label: string, baseId: string) => {
      if (e <= s || ov(excluded, s, e)) return;
      const val = sl(s, e);
      const len = e - s;
      if (len < l2.min_value_length || len > l2.max_value_length || containsCJK(val)) return;
      if (isZhPw && /^\d+$/.test(val)) {
        if (len >= l3.chinese_password_min_digits && (maxD <= 0 || len <= maxD)) {
          push("l3_zh_numeric_password", "L3", "password", label, s, e, scoreRandomness(val));
        }
        return;
      }
      if (isAllow(val)) return;
      const sc = scoreRandomness(val);
      if (sc < l3.min_score) return;
      const dir = sc >= l3.l2_direct_score;
      push(dir || baseId !== CTX ? baseId : "l3_context_randomness", dir ? "L2" : "L3", kind, label, s, e, sc);
    };

    const prepNext = (nl: Span): Span | null => {
      let s = skipSp(nl[0], nl[1]);
      let e = trimR(s, nl[1]);
      if (e <= s || "#>-*".includes(norm[s])) return null;
      if (isQuote(cc(s)) && scanQ(s + 1, e, cc(s)) === e - 1) {
        s++;
        e--;
      }
      const v = sl(s, e);
      return !v || /^\w+=/.test(v) || v.endsWith(":") ? null : [s, e];
    };

    const BR = "([{<)]}>";
    const scanProse = (start: number, lineEnd: number): [number, number, number] => {
      if (start >= lineEnd) return [start, start, start];
      if (isQuote(cc(start))) {
        const j = scanQ(start + 1, lineEnd, cc(start));
        if (j >= 0) return [start + 1, j, j + 1];
      }
      let p = start;
      let end = start;
      let d = 0;
      let open = 0;
      let call = true;
      const op = [0, 0, 0, 0];
      for (; p < lineEnd; p++) {
        const r = cc(p);
        if (cjkStop(p) || (!d && isSp(r))) break;
        if (!d && (r === 40 || r === 91) && p > start && call) {
          d = 1;
          open = r;
        } else if (d) {
          if (r === open) d++;
          else if (r === open + (open === 40 ? 1 : 2)) d--;
        }
        if (call && !isIdentChar(r) && r !== 46 && r !== 58) call = false;
        const ch = norm[p];
        const bi = BR.indexOf(ch);
        if (bi < 0 ? !".;,`*\"'".includes(ch) : bi < 4 ? ++op[bi] : op[bi - 4] && op[bi - 4]--) end = p + 1;
      }
      return [start, end, p];
    };

    const getLabel = (ls: number, ks: number, ke: number, zh: boolean) => {
      let s = ks;
      for (const lim = Math.max(ls, ks - (zh ? 8 : 32)); s > lim; s--) {
        const prev = cc(s - 1);
        if (!(zh ? (isCJKChar(prev) || (prev !== 95 && isIdentChar(prev))) && !isCJKProsePunctuation(oc[s - 1]) : isIdentChar(prev) || prev === 45)) break;
      }
      return sl(s, ke).trim();
    };

    const parsePaired = (start: number, end: number, nextLine: boolean): [number, number, number] | null => {
      let q = start;
      if (nextLine) {
        const sp = prepNext([start, end]);
        if (!sp) return null;
        [q, end] = sp;
      }
      let uS = q;
      let uE = 0;
      if (q < end && isQuote(cc(q))) {
        const cj = scanQ(q + 1, end, cc(q));
        if (cj > q) {
          const af = skipSp(cj + 1, end);
          const ac = af < end ? cc(af) : 0;
          const rhs = isPairSep(ac) ? skipSp(af + 1, end) : end;
          const rj = rhs < end && isQuote(cc(rhs)) ? scanQ(rhs + 1, end, cc(rhs)) : -1;
          if (isPairSep(ac) && ((rj > rhs && !containsCJK(sl(rhs + 1, rj))) || !/[/:,;]/.test(sl(q + 1, cj)) || ac === 47)) {
            uS = q + 1;
            uE = cj;
            q = cj + 1;
          } else {
            q++;
            end = cj;
          }
        } else if (!nextLine && cc(q) === 96) q++;
      }
      if (!uE) {
        uS = q;
        while (q < end && !isSp(cc(q)) && !isPairSep(cc(q)) && !isCJKProsePunctuation(oc[q])) q++;
        uE = q;
      }
      const user = low(sl(uS, uE));
      if (!user || (/^(?:https?|ftp)$/.test(user) && norm.startsWith("://", q))) return null;
      q = skipSp(q, end);
      if (q >= end || !isPairSep(cc(q)) || (nextLine && cc(q) === 58 && getKW(ctxMeta, user))) return null;
      const r = scanProse(skipSp(q + 1, end), end);
      return r[1] > r[0] ? r : null;
    };

    const KM = "PRIVATE KEY-----";
    const lineAt = (p: number, lim = nLen) => {
      const nl = norm.indexOf("\n", p);
      return sl(p, nl >= 0 && nl <= lim ? nl : lim).replace(/\r+$/, "");
    };

    for (const [rule, re, hints] of l1Rules) {
      if (cands.length >= maxM) break;
      if (hints.some((h) => !norm.includes(h))) continue;

      if (rule.match_mode === "pem") {
        for (let pos = 0, ne = -1, s: number; (s = norm.indexOf("-----BEGIN ", pos)) >= 0; ) {
          const h = lineAt(s);
          const he = s + h.length;
          if (!h.endsWith(KM)) {
            pos = s + 11;
            continue;
          }
          if (ne < he && (ne = norm.indexOf("-----END ", he)) < 0) break;
          const endLim = Math.min(nLen, s + lim.max_pem_length);
          if (ne >= endLim) {
            pos = he;
            continue;
          }
          const f = lineAt(ne, endLim);
          if (!f.endsWith(KM)) {
            pos = ne + 9;
            continue;
          }
          const e = (pos = ne + f.length);
          if (!ov(excluded, s, e)) push(rule.id, "L1", rule.kind, rule.default_label, s, e);
        }
        continue;
      }

      if (!re) continue;
      for (const m of norm.matchAll(re)) {
        if (cands.length >= maxM) break;
        const grp = rule.capture_group ?? 0;
        const span = m.indices?.[grp];
        if (!span || span[1] <= span[0]) continue;
        const [s, e] = span;
        if (ov(excluded, s, e)) continue;
        if (rule.boundary_mode === "token" && (isIdentChar(cc(s - 1)) || cc(s - 1) === 45 || isIdentChar(cc(e)) || cc(e) === 45)) continue;
        const val = sl(s, e);
        if (
          (rule.min_len && val.length < rule.min_len) ||
          (rule.max_len && val.length > rule.max_len) ||
          (rule.require_digit && !/\d/.test(val)) ||
          (rule.require_alpha && !/[A-Za-z]/.test(val)) ||
          rule.exclude_exact?.includes(val) ||
          rule.exclude_suffixes?.some((suf) => val.endsWith(suf)) ||
          (grp > 0 && isAllow(val))
        ) continue;
        push(rule.id, "L1", rule.kind, rule.default_label, s, e);
      }
    }

    const lines: Span[] = [];
    for (let s = 0, nl: number; ; s = nl + 1) {
      nl = norm.indexOf("\n", s);
      const e = nl < 0 ? nLen : nl;
      lines.push([s, cc(e - 1) === 13 ? e - 1 : e]);
      if (nl < 0) break;
    }

    for (let i = 0; i < lines.length && cands.length < maxM; i++) {
      const [ls, le] = lines[i];
      if (le <= ls || le - ls > lim.max_line_length || excluded.some((x) => x[0] <= ls && x[1] >= le)) continue;

      const lineStr = sl(ls, le);
      const nl = lines[i + 1];
      if (lineStr.includes("=")) {
        const envM = /^[ \t]*(?:export[ \t]+)?([A-Za-z_]\w*)[ \t]*=(?!=)[ \t]*(.*)$/.exec(lineStr);
        if (envM && isEnvKey(envM[1])) {
          const rhs = envM[2];
          if (rhs) {
            let vS = le - rhs.length;
            let vE = trimR(vS, le);
            const q = cc(vS);
            if (q === 34 || q === 39) {
              const j = scanQ(++vS, le, q);
              if (j >= 0) vE = j;
            } else if (q === 35 && (vS + 1 === vE || isSp(cc(vS + 1)))) vE = vS;
            if (vE > vS) evalCand(vS, vE, false, "env", envM[1], "l2_env_assignment");
          }
          continue;
        }
      }

      const consumed: Span[] = [];
      pairedRe.lastIndex = 0;
      for (let m: RegExpExecArray | null; (m = pairedRe.exec(lineStr)); ) {
        const pos = ls + m.index;
        const kwEnd = pos + m[0].length;
        const [zh] = getKW(pairedMeta, m[0])!;
        if (!zh && ((pos > ls && isIdentChar(cc(pos - 1))) || (kwEnd < le && isIdentChar(cc(kwEnd))))) {
          pairedRe.lastIndex = m.index + 1;
          continue;
        }
        let q = skipWrap(kwEnd, le);
        if (q >= le || (cc(q) !== 58 && cc(q) !== 61 && !isSp(cc(q)))) continue;
        const hasColon = cc(q) === 58;
        q = skipSp(hasColon || cc(q) === 61 ? skipWrap(q + 1, le) : q, le);
        const res = q < le ? parsePaired(q, le, false) : hasColon && nl ? parsePaired(nl[0], nl[1], true) : null;
        if (res) {
          evalCand(res[0], res[1], zh, "password", getLabel(ls, pos, kwEnd, zh), "l2_paired_password");
          const endPos = q < le ? res[2] : kwEnd;
          consumed.push([pos, endPos]);
          pairedRe.lastIndex = endPos - ls;
        }
      }

      ctxRe.lastIndex = 0;
      for (let m: RegExpExecArray | null; (m = ctxRe.exec(lineStr)); ) {
        const pos = ls + m.index;
        const kwEnd = pos + m[0].length;
        if (consumed.length && ov(consumed, pos, kwEnd)) continue;
        const [zh, pw] = getKW(ctxMeta, m[0])!;
        const kind: Kind = pw ? "password" : "api_key";
        if (!zh) {
          const pc = pos > ls ? charClass(cc(pos - 1)) : 3;
          if ((kwEnd < le && isIdentChar(cc(kwEnd))) || (!pc && !charClass(cc(pos))) || pc === 2) {
            ctxRe.lastIndex = m.index + 1;
            continue;
          }
        }
        let q = skipSp(skipWrap(kwEnd + +(cc(kwEnd) === 63), le), le);
        const r = q < le ? cc(q) : 0;
        const hasColon = r === 58;
        if (hasColon || (r === 61 && cc(q + 1) !== 61) || (zh && (r === 0x662f || r === 0x4e3a || r === 0x70ba))) q++;
        else if (!(zh && q > kwEnd && q < le)) continue;
        q = skipSp(skipWrap(q, le), le);
        const label = getLabel(ls, pos, kwEnd, zh);

        if (q < le) {
          const [vS, vE, nextPos] = scanProse(q, le);
          if (vE > vS) {
            evalCand(vS, vE, zh && pw, kind, label, CTX);
            ctxRe.lastIndex = nextPos - ls;
          }
        } else if (hasColon && nl) {
          const sp = prepNext(nl);
          if (sp) {
            const [ns, ne] = sp;
            let j = ns;
            while (j < ne && !isSp(cc(j)) && !cjkStop(j)) j++;
            const cp = norm.indexOf(":", ns);
            if (j === ne && !(cp > ns && cp < ne && getKW(ctxMeta, sl(ns, cp)))) evalCand(ns, ne, zh && pw, kind, label, CTX);
          }
        }
      }
    }

    if (!cands.length) return [];

    cands.sort(
      (a, b) =>
        b[5] - b[4] - (a[5] - a[4]) ||
        +a[1][1] - +b[1][1] ||
        a[4] - b[4] ||
        (a[0] < b[0] ? -1 : +(a[0] > b[0])),
    );

    const kept: Candidate[] = [];
    for (const c of cands) {
      if (kept.length >= maxM) break;
      if (kept.some((k) => c[4] < k[5] && c[5] > k[4])) continue;
      if (c[1] === "L1") c[3] = cands.find((x) => x[1] !== "L1" && x[3] && x[4] === c[4] && x[5] === c[5])?.[3] ?? c[3];
      kept.push(c);
    }

    let uCur = 0;
    let bCur = 0;
    const toByte = (pos: number) => ((bCur = utf8ByteOffsetAtUTF16(prep._raw, pos, uCur, bCur)), (uCur = pos), bCur);

    return kept
      .sort((a, b) => a[4] - b[4])
      .map(([ruleId, layer, kind, label, s, e, score]) => {
        const start = prep._us[s];
        const end = prep._ue[e - 1];
        return mkMatch(ruleId, layer, kind, label, prep._raw, start, end, toByte(start), toByte(end), score);
      });
  };

  return { rules, scan, rewrite: (input, options) => rewriteMatches(input, scan(input), options), rewriteRange, scoreRandomness };
}

export function rewriteRange(input: string, start: number, end: number, options: ManualRangeOptions = {}): RewriteResult {
  if (!isValidUTF16Range(input, start, end)) throw new RangeError("invalid range");
  const bs = utf8ByteOffsetAtUTF16(input, start);
  const match = mkMatch(
    "manual_selection",
    "L2",
    options.kind || "generic",
    options.label || "手动标记凭据",
    input,
    start,
    end,
    bs,
    utf8ByteOffsetAtUTF16(input, end, start, bs),
    1,
  );
  return rewriteMatches(input, [match], { handles: [options.handle || "T1"], placeholder: options.placeholder });
}

let cachedDefault: DetectEngine | null = null;
export const getDefaultEngine = (): DetectEngine => (cachedDefault ??= createEngine(defaultRules));
export const scan = (input: string): Match[] => getDefaultEngine().scan(input);
export const rewrite = (input: string, options?: RewriteOptions): RewriteResult => rewriteMatches(input, scan(input), options);
export const scoreRandomness = (value: string): number => getDefaultEngine().scoreRandomness(value);
