import { charClass as cls } from "./nfkc.js";

export function computeRandomnessScore(value: string, bigrams: Set<string>, minUnique: number): number {
  const n = value.length;
  if (n < 2) return 0;
  const seen = new Set<number>();
  let mask = 0;
  let snake = true;
  let sum = 0;
  let a = 0;
  let ca = 0;

  for (let i = 0; i < n; i++) {
    const b = value.charCodeAt(i);
    if (b < 33 || b > 126) return 0;
    seen.add(b);
    const cb = cls(b);
    mask |= 1 << cb;
    if (cb === 3 && b !== 95 && b !== 45) snake = false;
    if (i) {
      let p = 0.95;
      if (a === b) p = 0;
      else if (ca === 2 && cb === 2) p = (a - b) ** 2 === 1 ? 0.1 : 0.35;
      else if (ca < 2 && cb < 2) {
        const la = ca ? a + 32 : a;
        const lb = cb ? b + 32 : b;
        p = bigrams.has(String.fromCharCode(la, lb))
          ? ca === cb ? 0.2 : ca ? 0.25 : 0.4
          : ca === cb ? ((la - lb) ** 2 === 1 ? 0.25 : 0.85) : 0.95;
      } else if (ca === 3 && cb === 3) p = 0.8;
      else if (a === 95 || a === 45 || b === 95 || b === 45) p = (ca === 3 ? cb : ca) < 2 ? 0.35 : 0.9;
      sum += p;
    }
    a = b;
    ca = cb;
  }

  let avg = sum / (n - 1);
  if (seen.size < (minUnique || 3)) avg *= 0.25;
  if (!(mask & 12) && n < 12) avg *= 0.75;
  if (mask === 7 || mask === 11 || mask > 12) avg = Math.min(1, avg + 0.08);
  if (!(mask & 4) && (mask & 8) && snake && avg < 0.6) avg *= 0.8;
  return Math.round(avg * 1000) / 1000;
}
