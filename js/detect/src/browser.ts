import { getDefaultEngine } from "./engine.js";
import { defaultRules } from "./rules.js";
import type {
  DropEventLike,
  EventTargetLike,
  FileLike,
  KeyboardEventLike,
  Match,
  PasteEventLike,
  PasteInterceptorOptions,
  RewriteOptions,
  RewriteResult,
  RuleSet,
  SensitiveFileMatch,
  SessionIgnoreMemory,
  TextInputLike,
} from "./types.js";

/** Synchronous 64-bit dual FNV-1a hex hash for session "send raw" ignore memory. */
export function hashFragment(input: string): string {
  let h1 = 0x811c9dc5;
  let h2 = 0x050c5d1f;
  for (let i = 0; i < input.length; i++) {
    const c = input.charCodeAt(i);
    h1 = Math.imul(h1 ^ (c & 0xff), 0x01000193);
    h2 = Math.imul(h2 ^ (c >>> 8) ^ (c & 0xff), 0x01000193);
  }
  return (h1 >>> 0).toString(16).padStart(8, "0") + (h2 >>> 0).toString(16).padStart(8, "0");
}

/** Session-scoped ignore memory preventing Enter from re-blocking user-approved raw text. */
export function createIgnoreMemory(): SessionIgnoreMemory {
  const hashes = new Set<string>();
  return {
    remember(fragment: string): string {
      const h = hashFragment(fragment);
      hashes.add(h);
      return h;
    },
    rememberMatches(text: string, matches: Match[]): void {
      if (text) hashes.add(hashFragment(text));
      for (const m of matches) hashes.add(hashFragment(m.value));
    },
    isIgnored(fragment: string): boolean {
      return hashes.has(hashFragment(fragment));
    },
    filterUnignored(text: string, matches: Match[]): Match[] {
      if (matches.length === 0 || (text && hashes.has(hashFragment(text)))) return [];
      return matches.filter((m) => !hashes.has(hashFragment(m.value)));
    },
    clear(): void {
      hashes.clear();
    },
    get size(): number {
      return hashes.size;
    },
  };
}

/** Returns true during IME composition so Enter commits candidates without triggering interception. */
export function isIMEComposingEvent(event: KeyboardEventLike): boolean {
  return event.isComposing === true || event.keyCode === 229 || event.which === 229;
}

/** Identifies pasted or dropped sensitive secret files (.env, .pem, .key, etc.). */
export function inspectSensitiveFiles(
  files: ArrayLike<FileLike> | null | undefined,
  rules: RuleSet = defaultRules,
): SensitiveFileMatch[] {
  if (!files || files.length === 0) return [];
  const p = rules.sensitive_file_patterns;
  const exact = new Set(p.exact_names.map((n) => n.toLowerCase()));
  const prefixes = p.prefixes.map((s) => s.toLowerCase());
  const exts = p.extensions.map((s) => s.toLowerCase());
  const hits: SensitiveFileMatch[] = [];

  for (let i = 0; i < files.length; i++) {
    const file = files[i];
    if (!file?.name) continue;
    const base = file.name.split(/[\\/]/).pop()!.toLowerCase();
    if (exact.has(base)) {
      hits.push({ file, reason: "exact_name", matchedRule: base });
      continue;
    }
    const pref = prefixes.find((s) => base.startsWith(s));
    if (pref) {
      hits.push({ file, reason: "prefix", matchedRule: pref });
      continue;
    }
    const ext = exts.find((s) => base.endsWith(s));
    if (ext) hits.push({ file, reason: "extension", matchedRule: ext });
  }
  return hits;
}

/** Reads the active user selection from an <input> or <textarea> for manual secret marking. */
export function extractSelection(
  element: TextInputLike,
): { start: number; end: number; value: string } | null {
  if (typeof element.value !== "string") return null;
  const { selectionStart: start, selectionEnd: end } = element;
  if (typeof start !== "number" || typeof end !== "number" || start >= end) return null;
  return { start, end, value: element.value.slice(start, end) };
}

function defaultIsSubmitKey(e: KeyboardEventLike): boolean {
  return e.key === "Enter" && !e.shiftKey && !e.ctrlKey && !e.metaKey && !e.altKey;
}

function applyTextToTarget(target: TextInputLike, source: "paste" | "enter", replacement: string): void {
  if (typeof target.value === "string") {
    if (source === "paste") {
      const start = typeof target.selectionStart === "number" ? target.selectionStart : target.value.length;
      const end = typeof target.selectionEnd === "number" ? target.selectionEnd : start;
      if (typeof target.setRangeText === "function") {
        target.setRangeText(replacement, start, end, "end");
      } else {
        target.value = target.value.slice(0, start) + replacement + target.value.slice(end);
      }
    } else {
      target.value = replacement;
    }
  } else if ("textContent" in target) {
    target.textContent = replacement;
  }
  if (typeof target.dispatchEvent === "function" && typeof Event === "function") {
    target.dispatchEvent(new Event("input", { bubbles: true }));
  }
}

/**
 * Attaches a synchronous capture-phase paste (and optional drop / Enter) interceptor
 * to title inputs, body textareas, or contenteditable editors.
 */
export function attachPasteInterceptor(
  target: EventTargetLike,
  options: PasteInterceptorOptions,
): () => void {
  const engine = options.engine ?? getDefaultEngine();
  const ignoreMemory = options.ignoreMemory ?? createIgnoreMemory();
  const fieldRole = options.fieldRole ?? "generic";
  const isSubmitKey = options.isSubmitKey ?? defaultIsSubmitKey;

  const dispatchIfSecrets = (
    source: "paste" | "enter",
    text: string,
    event: PasteEventLike | KeyboardEventLike,
  ): void => {
    if (!text) return;
    const matches = ignoreMemory.filterUnignored(text, engine.scan(text));
    if (matches.length === 0) return;
    event.preventDefault();
    event.stopImmediatePropagation?.();
    const preview = engine.rewrite(text, options.rewriteOptions);
    options.onSecretsDetected({
      source,
      fieldRole,
      text,
      matches,
      preview,
      target,
      event,
      allowRaw: () => ignoreMemory.rememberMatches(text, matches),
      applyRewrite: (rewriteOpts?: RewriteOptions): RewriteResult => {
        const res = rewriteOpts ? engine.rewrite(text, rewriteOpts) : preview;
        applyTextToTarget(target, source, res.rewritten);
        return res;
      },
    });
  };

  const checkFiles = (
    files: ArrayLike<FileLike> | null | undefined,
    event: PasteEventLike | DropEventLike,
  ): boolean => {
    if (!options.onSensitiveFiles) return false;
    const hits = inspectSensitiveFiles(files, engine.rules);
    if (hits.length === 0) return false;
    event.preventDefault();
    event.stopImmediatePropagation?.();
    options.onSensitiveFiles(hits, event);
    return true;
  };

  const onPaste = (event: PasteEventLike) => {
    const cd = event.clipboardData;
    if (!cd || checkFiles(cd.files, event)) return;
    dispatchIfSecrets("paste", cd.getData("text/plain"), event);
  };

  const onDrop = (event: DropEventLike) => {
    checkFiles(event.dataTransfer?.files, event);
  };

  const onKeyDown = (event: KeyboardEventLike) => {
    if (isIMEComposingEvent(event) || !isSubmitKey(event)) return;
    const text = typeof target.value === "string" ? target.value : (target.textContent ?? "");
    dispatchIfSecrets("enter", text, event);
  };

  const bindings: Array<[string, (e: any) => void]> = [["paste", onPaste]];
  if (options.interceptDrop) bindings.push(["drop", onDrop]);
  if (options.interceptEnter) bindings.push(["keydown", onKeyDown]);
  for (const [ev, fn] of bindings) target.addEventListener(ev, fn, true);
  return () => {
    for (const [ev, fn] of bindings) target.removeEventListener(ev, fn, true);
  };
}
