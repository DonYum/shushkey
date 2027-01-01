export interface Preprocessed {
  _raw: string;
  _norm: string;
  _len: number;
  _nc: Int32Array;
  _oc: Int32Array;
  _bs: Int32Array;
  _be: Int32Array;
  _us: Int32Array;
  _ue: Int32Array;
  _u2c: Int32Array;
  _c2u: Int32Array;
}

export const utf8ByteLen = (cp: number): number =>
  cp <= 0x7f ? 1 : cp <= 0x7ff ? 2 : cp <= 0xffff ? 3 : 4;

export function utf8ByteOffsetAtUTF16(str: string, target: number): number {
  let bytes = 0;
  for (let u = 0; u < target && u < str.length; ) {
    const cp = str.codePointAt(u)!;
    bytes += utf8ByteLen(cp);
    u += cp > 0xffff ? 2 : 1;
  }
  return bytes;
}

export function preprocess(raw: string, maxBytes: number, zwSet: Set<number>): Preprocessed {
  const rawLen = raw.length;
  let cap = rawLen + 16;
  let nc = new Int32Array(cap);
  let oc = new Int32Array(cap);
  let bs = new Int32Array(cap);
  let be = new Int32Array(cap);
  let us = new Int32Array(cap);
  let ue = new Int32Array(cap);
  let c2u = new Int32Array(cap + 1);

  const grow = () => {
    cap = cap * 2 + 16;
    const resize = (a: Int32Array, extra = 0) => {
      const b = new Int32Array(cap + extra);
      b.set(a);
      return b;
    };
    nc = resize(nc);
    oc = resize(oc);
    bs = resize(bs);
    be = resize(be);
    us = resize(us);
    ue = resize(ue);
    c2u = resize(c2u, 1);
  };

  const parts: string[] = [];
  let len = 0;
  let normU16 = 0;
  let bytePos = 0;
  let uPos = 0;
  let runStart = 0;

  while (uPos < rawLen) {
    const code = raw.charCodeAt(uPos);
    if (code < 0x80) {
      if (maxBytes > 0 && bytePos + 1 > maxBytes) break;
      if (len >= cap) grow();
      c2u[len] = normU16++;
      nc[len] = code;
      oc[len] = code;
      bs[len] = bytePos;
      be[len] = ++bytePos;
      us[len] = uPos;
      ue[len] = ++uPos;
      len++;
      continue;
    }

    if (uPos > runStart) parts.push(raw.slice(runStart, uPos));

    const cp = raw.codePointAt(uPos)!;
    const uUnits = cp > 0xffff ? 2 : 1;
    const bLen = utf8ByteLen(cp);
    if (maxBytes > 0 && bytePos + bLen > maxBytes) {
      runStart = uPos;
      break;
    }

    const bS = bytePos;
    const bE = (bytePos += bLen);
    const uS = uPos;
    const uE = (uPos += uUnits);
    runStart = uPos;

    if (zwSet.has(cp)) continue;

    const mapped = String.fromCodePoint(cp).normalize("NFKC");
    parts.push(mapped);
    for (let m = 0; m < mapped.length; ) {
      const mcp = mapped.codePointAt(m)!;
      const mu = mcp > 0xffff ? 2 : 1;
      if (len >= cap) grow();
      c2u[len] = normU16;
      normU16 += mu;
      nc[len] = mcp;
      oc[len] = cp;
      bs[len] = bS;
      be[len] = bE;
      us[len] = uS;
      ue[len] = uE;
      len++;
      m += mu;
    }
  }

  if (uPos > runStart) parts.push(raw.slice(runStart, uPos));
  const norm = parts.length === 1 ? parts[0] : parts.join("");
  c2u[len] = norm.length;

  const u2c = new Int32Array(norm.length + 1);
  let cIdx = 0;
  for (let i = 0; i < norm.length; ) {
    const u = norm.charCodeAt(i);
    const step = u >= 0xd800 && u <= 0xdbff && i + 1 < norm.length ? 2 : 1;
    u2c[i] = cIdx;
    if (step === 2) u2c[i + 1] = cIdx;
    i += step;
    cIdx++;
  }
  u2c[norm.length] = cIdx;

  return { _raw: raw, _norm: norm, _len: len, _nc: nc, _oc: oc, _bs: bs, _be: be, _us: us, _ue: ue, _u2c: u2c, _c2u: c2u };
}

export const sliceNormChars = (p: Preprocessed, s: number, e: number): string =>
  p._norm.slice(p._c2u[s], p._c2u[e]);

export const isCJKChar = (cp: number): boolean =>
  cp >= 0x3040 &&
  ((cp >= 0x4e00 && cp <= 0x9fff) ||
    (cp >= 0x3400 && cp <= 0x4dbf) ||
    (cp >= 0xf900 && cp <= 0xfaff) ||
    cp <= 0x30ff ||
    (cp >= 0xac00 && cp <= 0xd7af));

const CJK_PUNCT_SET = new Set(Array.from("，。、；（）【】《》「」『』“”‘’！？：　", (c) => c.charCodeAt(0)));

export const isCJKProsePunctuation = (origCp: number): boolean =>
  origCp >= 0x2018 && ((origCp >= 0x3000 && origCp <= 0x303f) || CJK_PUNCT_SET.has(origCp));

export const isIdentChar = (cp: number): boolean =>
  (cp >= 97 && cp <= 122) || (cp >= 65 && cp <= 90) || (cp >= 48 && cp <= 57) || cp === 95;

export const isTokenBoundaryChar = (cp: number): boolean => !isIdentChar(cp) && cp !== 45;

export const containsCJK = (s: string): boolean => {
  for (let i = 0; i < s.length; i++) {
    if (isCJKChar(s.charCodeAt(i))) return true;
  }
  return false;
};
