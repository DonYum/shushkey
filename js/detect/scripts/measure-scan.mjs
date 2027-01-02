// The Go harness supplies identical UTF-8 input to both detectors.
import { readFileSync } from "node:fs";
import { scan } from "../dist/index.js";

const { input, want, count, warmup } = JSON.parse(readFileSync(0, "utf8"));
const samples = [];
for (let i = 0; i <= count + warmup; i++) {
  const start = process.hrtime.bigint();
  const matches = scan(input);
  const ns = Number(process.hrtime.bigint() - start);
  if (matches.length !== want) throw new Error("unexpected match count");
  if (i === 0 || i > warmup) samples.push(ns);
}
process.stdout.write(JSON.stringify(samples));
