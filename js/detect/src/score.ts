const cls = (c: number): number =>
  c >= 97 && c <= 122 ? 0 : c >= 65 && c <= 90 ? 1 : c >= 48 && c <= 57 ? 2 : 3;

export function computeRandomnessScore(
  value: string,
  bigrams: Set<string>,
  minUnique: number,
): number {
  const n = value.length;
  if (n < 2) return 0;

  const seen = new Uint8Array(128);
  let unique = 0;
  let mask = 0; // bit 0=lower, 1=upper, 2=digit, 3=symbol
  let onlySnakeKebab = true;

  for (let i = 0; i < n; i++) {
    const c = value.charCodeAt(i);
    if (c < 33 || c > 126) return 0;
    if (!seen[c]) {
      seen[c] = 1;
      unique++;
    }
    const k = cls(c);
    mask |= 1 << k;
    if (k === 3 && c !== 95 && c !== 45) onlySnakeKebab = false;
  }

  let sum = 0;
  for (let i = 0; i < n - 1; i++) {
    const a = value.charCodeAt(i);
    const b = value.charCodeAt(i + 1);
    const ca = cls(a);
    const cb = cls(b);

    let p: number;
    if (a === b) {
      p = 0;
    } else if (ca === 2 && cb === 2) {
      p = Math.abs(a - b) === 1 ? 0.1 : 0.35;
    } else if (ca < 2 && cb < 2) {
      const la = ca === 1 ? a + 32 : a;
      const lb = cb === 1 ? b + 32 : b;
      if (bigrams.has(String.fromCharCode(la, lb))) {
        p = ca === cb ? 0.2 : ca === 1 ? 0.25 : 0.4;
      } else {
        p = ca === cb ? (Math.abs(la - lb) === 1 ? 0.25 : 0.85) : 0.95;
      }
    } else if (ca === 3 && cb === 3) {
      p = 0.8;
    } else {
      const aSep = a === 95 || a === 45;
      const bSep = b === 95 || b === 45;
      p = (aSep && cb < 2) || (bSep && ca < 2) ? 0.35 : (aSep && cb === 2) || (bSep && ca === 2) ? 0.9 : 0.95;
    }
    sum += p;
  }

  let avg = sum / (n - 1);
  if (unique < (minUnique || 3)) avg *= 0.25;
  if (!(mask & 12) && n < 12) avg *= 0.75;
  const classes = (mask & 1) + ((mask >> 1) & 1) + ((mask >> 2) & 1) + ((mask >> 3) & 1);
  if (classes >= 3) avg = Math.min(1, avg + 0.08);
  if (!(mask & 4) && (mask & 8) && onlySnakeKebab && avg < 0.6) avg *= 0.8;

  return Math.round(avg * 1000) / 1000;
}
