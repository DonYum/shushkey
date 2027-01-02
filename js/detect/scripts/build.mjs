import { execFileSync } from "node:child_process";
import { cpSync, mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";
import { build } from "esbuild";

const __dirname = dirname(fileURLToPath(import.meta.url));
const rootDir = resolve(__dirname, "..");
const distDir = resolve(rootDir, "dist");

rmSync(distDir, { recursive: true, force: true });
mkdirSync(distDir, { recursive: true });

const commonOpts = {
  entryPoints: [resolve(rootDir, "src/index.ts")],
  bundle: true,
  minify: true,
  treeShaking: true,
  mangleProps: /^_/,
  target: "es2022",
  legalComments: "none",
};

const esmOut = resolve(distDir, "index.js");
await build({ ...commonOpts, format: "esm", outfile: esmOut });

// Emit lean CommonJS wrapper directly from the bundled ESM output (avoids ~240 B of unused esbuild __copyProps helpers).
const esmCode = readFileSync(esmOut, "utf8");
const expMatch = esmCode.match(/export\{([^}]+)\};?\s*$/);
if (!expMatch) {
  throw new Error("build: failed to locate ESM export clause in dist/index.js");
}
const cjsProps = expMatch[1]
  .split(",")
  .map((part) => {
    const [local, exported] = part.trim().split(/\s+as\s+/);
    return `${exported || local}:${local}`;
  })
  .join(",");
const cjsCode =
  '"use strict";' +
  esmCode.slice(0, expMatch.index) +
  `Object.assign(exports,{__esModule:!0,${cjsProps}});\n`;
writeFileSync(resolve(distDir, "index.cjs"), cjsCode);

// Generate .d.ts declarations and flatten to dist/*.d.ts
const dtsTmp = resolve(distDir, "_dts_tmp");
execFileSync(
  resolve(rootDir, "node_modules/.bin/tsc"),
  ["--project", resolve(rootDir, "tsconfig.build.json"), "--outDir", dtsTmp],
  { stdio: "inherit" },
);

const nestedSrcDts = resolve(dtsTmp, "js/detect/src");
cpSync(nestedSrcDts, distDir, { recursive: true });
rmSync(dtsTmp, { recursive: true, force: true });

for (const file of ["index.js", "index.cjs"]) {
  const full = resolve(distDir, file);
  const raw = readFileSync(full);
  const gz = gzipSync(raw, { level: 9 });
  console.log(
    `dist/${file}: raw=${statSync(full).size} B (${(raw.length / 1024).toFixed(2)} KB), gzip=${gz.length} B (${(gz.length / 1024).toFixed(2)} KB)`,
  );
}
