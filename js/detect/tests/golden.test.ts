import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { rewrite, rewriteMatches, rewriteRange, scan, scoreRandomness } from "../src/index.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const goldenPath = resolve(__dirname, "../../../rules/golden_test.json");

interface GoldenMatch {
  rule_id: string;
  layer: string;
  kind: string;
  label: string;
  value?: string;
  value_parts?: string[];
  byte_start: number;
  byte_end: number;
  utf16_start: number;
  utf16_end: number;
}

interface GoldenCase {
  name: string;
  input?: string;
  input_parts?: string[];
  rewritten: string;
  matches: GoldenMatch[];
}

interface GoldenFile {
  version: string;
  cases: GoldenCase[];
}

const golden: GoldenFile = JSON.parse(readFileSync(goldenPath, "utf8"));

describe("cross-language golden_test.json parity", () => {
  it("contains at least 40 regression cases", () => {
    expect(golden.cases.length).toBeGreaterThanOrEqual(40);
  });

  for (const tc of golden.cases) {
    it(tc.name, () => {
      const input = tc.input_parts ? tc.input_parts.join("") : (tc.input ?? "");
      const res = rewrite(input);
      expect(res.rewritten).toBe(tc.rewritten);
      expect(res.matches).toHaveLength(tc.matches.length);

      for (let i = 0; i < tc.matches.length; i++) {
        const got = res.matches[i];
        const want = tc.matches[i];
        const wantVal = want.value_parts ? want.value_parts.join("") : (want.value ?? "");
        expect(got.ruleId).toBe(want.rule_id);
        expect(got.layer).toBe(want.layer);
        expect(got.kind).toBe(want.kind);
        expect(got.label).toBe(want.label);
        expect(got.value).toBe(wantVal);
        expect(got.byteStart).toBe(want.byte_start);
        expect(got.byteEnd).toBe(want.byte_end);
        expect(got.start).toBe(want.utf16_start);
        expect(got.end).toBe(want.utf16_end);
        expect(input.slice(got.start, got.end)).toBe(got.value);
      }
    });
  }
});

describe("manual range rewrite & randomness scorer", () => {
  it("rewrites manual UTF-16 selection including non-BMP emoji prefix", () => {
    const input = "🔑 pin: 1234";
    const res = rewriteRange(input, 8, 12, {
      handle: "T9",
      label: "PIN",
      kind: "password",
    });
    expect(res.rewritten).toBe("🔑 pin: [凭据 $T9]");
    expect(res.matches[0]).toMatchObject({
      ruleId: "manual_selection",
      value: "1234",
      start: 8,
      end: 12,
      byteStart: 10,
      byteEnd: 14,
      label: "PIN",
      kind: "password",
    });
  });

  it("rejects surrogate-splitting and out-of-bounds manual UTF-16 ranges", () => {
    const input = "🔑A"; // 5 UTF-8 bytes (4 + 1), 3 UTF-16 units (2 + 1)
    for (const [s, e] of [
      [0, 1],
      [1, 2],
      [1, 3],
      [-1, 2],
      [0, 4],
      [2, 2],
      [3, 2],
      [0.5, 2],
    ]) {
      expect(() => rewriteRange(input, s, e)).toThrow(RangeError);
    }

    const emoji = rewriteRange(input, 0, 2, { handle: "T1" });
    expect(emoji.rewritten).toBe("[凭据 $T1]A");
    expect(emoji.matches[0]).toMatchObject({ value: "🔑", start: 0, end: 2, byteStart: 0, byteEnd: 4 });

    const tail = rewriteRange(input, 2, 3, { handle: "T2" });
    expect(tail.rewritten).toBe("🔑[凭据 $T2]");
    expect(tail.matches[0]).toMatchObject({ value: "A", start: 2, end: 3, byteStart: 4, byteEnd: 5 });

    const full = rewriteRange(input, 0, 3, { handle: "T3" });
    expect(full.rewritten).toBe("[凭据 $T3]");
    expect(full.matches[0]).toMatchObject({ value: "🔑A", start: 0, end: 3, byteStart: 0, byteEnd: 5 });
  });

  it("rewriteMatches rewrites only the selected subset with aligned handles", () => {
    const input = "口令：s3cr3t!99\n口令：Xy9#kL2m";
    const all = scan(input);
    expect(all).toHaveLength(2);

    const onlyB = rewriteMatches(input, [all[1]], { handles: ["T9"] });
    expect(onlyB.rewritten).toBe("口令：s3cr3t!99\n口令：[凭据 $T9]");
    expect(onlyB.matches).toHaveLength(1);
    expect(onlyB.replacements).toHaveLength(1);
    expect(onlyB.replacements[0].handle).toBe("T9");
    expect(onlyB.replacements[0].match.value).toBe("Xy9#kL2m");

    const withStart = rewriteMatches(input, [all[1]], { startIndex: 5 });
    expect(withStart.rewritten).toBe("口令：s3cr3t!99\n口令：[凭据 $T5]");
  });

  it("separates real short secrets from identifiers and type names", () => {
    expect(scoreRandomness("s3cr3t!99")).toBeGreaterThanOrEqual(0.52);
    expect(scoreRandomness("Xy9#kL2m")).toBeGreaterThanOrEqual(0.52);
    expect(scoreRandomness("string")).toBeLessThan(0.45);
    expect(scoreRandomness("getUserPassword")).toBeLessThan(0.45);
    expect(scoreRandomness("my_secret_value")).toBeLessThan(0.45);
    expect(scoreRandomness("847291")).toBeLessThan(0.45);
  });
});

describe("100KB paste anti-ReDoS latency (<50ms)", () => {
  // Warm up engine synchronously.
  scan("warmup");

  const payloads: Array<{ name: string; text: string; expected: number }> = [
    {
      name: "100KB benign logs + 1 secret",
      text:
        "2027-01-01 INFO service=worker status=ok request_id=abc12345 latency_ms=12\n".repeat(1400) +
        "测试站密码：Xy9#kL2m\n",
      expected: 1,
    },
    {
      name: "100KB adversarial sk- without digits",
      text: "sk-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa ".repeat(2300),
      expected: 0,
    },
    {
      name: "100KB adversarial postgres:// without @",
      text: "postgres://user:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa ".repeat(2100),
      expected: 0,
    },
    {
      name: "100KB adversarial unclosed PEM headers",
      text: ("-----BEGIN RSA PRIVATE KEY-----\n" + "A".repeat(64) + "\n").repeat(1100),
      expected: 0,
    },
    {
      name: "100KB Base64 PNG Data URI",
      text: "data:image/png;base64," + "iVBORw0KGgoAAAANSUhEUgAA".repeat(4300),
      expected: 0,
    },
    {
      name: "100KB repeated allowlisted keywords",
      text: "password: string, secret: number, token: changeme, 密钥：AES-256-GCM\n".repeat(1500),
      expected: 0,
    },
    {
      name: "100KB adversarial paired trailing closing parens",
      text: (() => {
        const s = ("账号密码：\nadmin / " + ")".repeat(12000) + "\n").repeat(8);
        return s + " ".repeat(Math.max(0, 102400 - Buffer.byteLength(s, "utf8")));
      })(),
      expected: 0,
    },
    {
      name: "100KB adversarial label trailing closing brackets",
      text: (() => {
        const s = ("密码：" + "]".repeat(12000) + "\n").repeat(8);
        return s + " ".repeat(Math.max(0, 102400 - Buffer.byteLength(s, "utf8")));
      })(),
      expected: 0,
    },
    {
      name: "100KB adversarial label repeated open parens",
      text: (() => {
        const s = ("密码：a" + "(".repeat(12000) + "\n").repeat(8);
        return s + " ".repeat(Math.max(0, 102400 - Buffer.byteLength(s, "utf8")));
      })(),
      expected: 0,
    },
  ];

  for (const p of payloads) {
    it(`${p.name} completes in <50ms`, () => {
      expect(Buffer.byteLength(p.text, "utf8")).toBeGreaterThanOrEqual(95 * 1024);
      for (let run = 0; run < 2; run++) {
        const t0 = performance.now();
        const matches = scan(p.text);
        const elapsed = performance.now() - t0;
        expect(matches).toHaveLength(p.expected);
        expect(elapsed).toBeLessThan(50);
      }
    });
  }
});
