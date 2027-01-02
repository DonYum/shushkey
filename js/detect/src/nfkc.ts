export interface Preprocessed {
  _raw: string;
  _norm: string;
  _oc: number[];
  _us: number[];
  _ue: number[];
}

export const low = (s: string): string => s.toLowerCase();

export const utf8ByteLen = (cp: number): number => (cp <= 0x7f ? 1 : cp <= 0x7ff ? 2 : cp <= 0xffff ? 3 : 4);

export const isValidUTF16Range = (str: string, s: unknown, e: unknown): s is number => {
  const ok = (i: unknown): i is number =>
    Number.isInteger(i) &&
    !((str.charCodeAt((i as number) - 1) & 0xfc00) === 0xd800 && (str.charCodeAt(i as number) & 0xfc00) === 0xdc00);
  return ok(s) && ok(e) && s >= 0 && e <= str.length && s < e;
};

export function utf8ByteOffsetAtUTF16(str: string, target: number, u = 0, bytes = 0): number {
  for (; u < target && u < str.length; ) {
    const cp = str.codePointAt(u)!;
    bytes += utf8ByteLen(cp);
    u += cp > 0xffff ? 2 : 1;
  }
  return bytes;
}

export function preprocess(raw: string, maxBytes: number, zwSet: Set<number>): Preprocessed {
  const _oc: number[] = [];
  const _us: number[] = [];
  const _ue: number[] = [];
  let _norm = "";
  let bytePos = 0;
  let uPos = 0;
  let runStart = 0;

  while (uPos < raw.length) {
    const cp = raw.codePointAt(uPos)!;
    if (maxBytes > 0 && (bytePos += utf8ByteLen(cp)) > maxBytes) break;
    const uS = uPos;
    uPos += cp > 0xffff ? 2 : 1;
    let cnt = 1;
    if (cp >= 0x80) {
      if (uS > runStart) _norm += raw.slice(runStart, uS);
      runStart = uPos;
      if (zwSet.has(cp)) continue;
      const mapped = String.fromCodePoint(cp).normalize("NFKC");
      _norm += mapped;
      cnt = mapped.length;
    }
    for (; cnt--; ) {
      _oc.push(cp);
      _us.push(uS);
      _ue.push(uPos);
    }
  }

  if (uPos > runStart) _norm += raw.slice(runStart, uPos);
  return { _raw: raw, _norm, _oc, _us, _ue };
}

const CJK = /[\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uac00-\ud7af\uf900-\ufaff]/;

export const isCJKChar = (c: number): boolean => c > 0x303f && CJK.test(String.fromCharCode(c));

export const isCJKProsePunctuation = (c: number): boolean =>
  (c > 0x2fff && c < 0x3040) || "‘’“”，；（）！？：".includes(String.fromCharCode(c));

export const charClass = (c: number): number => (c > 96 && c < 123 ? 0 : c > 64 && c < 91 ? 1 : c > 47 && c < 58 ? 2 : 3);

export const isIdentChar = (c: number): boolean => charClass(c) < 3 || c === 95;

export const containsCJK = (s: string): boolean => CJK.test(s);
