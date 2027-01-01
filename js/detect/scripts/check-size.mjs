import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";

const __dirname = dirname(fileURLToPath(import.meta.url));
const rootDir = resolve(__dirname, "..");
const MAX_GZIP_BYTES = 10 * 1024; // 10 KB budget

const files = ["dist/index.js", "dist/index.cjs"];
let failed = false;

for (const rel of files) {
  const buf = readFileSync(resolve(rootDir, rel));
  const gz = gzipSync(buf, { level: 9 });
  const ok = gz.length < MAX_GZIP_BYTES;
  console.log(
    `${ok ? "OK" : "FAIL"} ${rel}: raw=${buf.length} B (${(buf.length / 1024).toFixed(2)} KB), gzip=${gz.length} B (${(gz.length / 1024).toFixed(2)} KB) [limit < ${MAX_GZIP_BYTES} B]`,
  );
  if (!ok) {
    failed = true;
  }
}

if (failed) {
  process.exit(1);
}
