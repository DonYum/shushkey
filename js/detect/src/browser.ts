import { getDefaultEngine, rewriteMatches } from "./engine.js";
import { isValidUTF16Range, low } from "./nfkc.js";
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

type TextSeg = [node: any, start: number, end: number];

/** Synchronous 64-bit dual FNV-1a hex hash for session "send raw" ignore memory. */
export function hashFragment(input: string): string {
  let h1 = 0x811c9dc5;
  let h2 = 0x050c5d1f;
  for (let i = 0; i < input.length; i++) {
    const c = input.charCodeAt(i);
    h1 = Math.imul(h1 ^ (c & 255), 0x01000193);
    h2 = Math.imul(h2 ^ (c >>> 8) ^ (c & 255), 0x01000193);
  }
  const hex = (n: number) => (n >>> 0).toString(16).padStart(8, "0");
  return hex(h1) + hex(h2);
}

/** Session-scoped ignore memory preventing Enter from re-blocking user-approved raw text. */
export function createIgnoreMemory(): SessionIgnoreMemory {
  const hashes = new Set<string>();
  const isIgnored = (s: string) => hashes.has(hashFragment(s));
  const remember = (s: string) => {
    const h = hashFragment(s);
    hashes.add(h);
    return h;
  };
  return {
    remember,
    rememberMatches(text, matches) {
      if (text) remember(text);
      for (const m of matches) remember(m.value);
    },
    isIgnored,
    filterUnignored: (text, matches) => (text && isIgnored(text) ? [] : matches.filter((m) => !isIgnored(m.value))),
    clear: () => hashes.clear(),
    get size() {
      return hashes.size;
    },
  };
}

/** Returns true during IME composition so Enter commits candidates without triggering interception. */
export const isIMEComposingEvent = (e: KeyboardEventLike): boolean => e.isComposing === true || e.keyCode === 229 || e.which === 229;

/** Identifies pasted or dropped sensitive secret files (.env, .pem, .key, etc.). */
export function inspectSensitiveFiles(
  files: ArrayLike<FileLike> | null | undefined,
  rules: RuleSet = defaultRules,
): SensitiveFileMatch[] {
  if (!files?.length) return [];
  const p = rules.sensitive_file_patterns;
  const hits: SensitiveFileMatch[] = [];
  const find = (a: string[], fn: (s: string) => boolean) => low(a.find((s) => fn(low(s))) ?? "");
  for (let i = 0; i < files.length; i++) {
    const file = files[i];
    const b = low(file?.name?.split(/[\\/]/).pop() ?? "");
    if (!b) continue;
    let r = find(p.exact_names, (s) => s === b);
    const reason: SensitiveFileMatch["reason"] | undefined = r
      ? "exact_name"
      : (r = find(p.prefixes, (s) => b.startsWith(s)))
        ? "prefix"
        : (r = find(p.extensions, (s) => b.endsWith(s)))
          ? "extension"
          : undefined;
    if (reason) hits.push({ file, reason, matchedRule: r });
  }
  return hits;
}

/** Reads the active user selection from an <input> or <textarea> for manual secret marking. */
export function extractSelection(element: TextInputLike): { start: number; end: number; value: string } | null {
  if (typeof element.value !== "string") return null;
  const { selectionStart: s, selectionEnd: e } = element;
  return isValidUTF16Range(element.value, s, e) ? { start: s, end: e!, value: element.value.slice(s, e!) } : null;
}

function readEditable(root: any): [string, TextSeg[]] {
  if (!root?.childNodes?.length) return [root?.textContent ?? "", []];
  let text = "";
  let nl = false;
  const segs: TextSeg[] = [];
  const sep = () => {
    if (text && !text.endsWith("\n")) text += "\n";
    nl = false;
  };
  const walk = (n: any) => {
    for (const ch of n.childNodes) {
      const tp = ch.nodeType;
      if (tp === 3 && ch.nodeValue) {
        if (nl) sep();
        segs.push([ch, text.length, (text += ch.nodeValue).length]);
      } else if (tp === 1) {
        const nm = ch.nodeName;
        if (nm === "BR") {
          text += "\n";
          nl = false;
        } else {
          const blk = /^(DIV|P|LI|PRE|TR|H[1-6]|BLOCKQUOTE)$/.test(nm);
          if (blk || nl) sep();
          walk(ch);
          nl = blk;
        }
      }
    }
  };
  walk(root);
  return [text, segs];
}

/**
 * Attaches a synchronous capture-phase paste (and optional drop / Enter) interceptor
 * to title inputs, body textareas, or contenteditable editors.
 */
export function attachPasteInterceptor(target: EventTargetLike, options: PasteInterceptorOptions): () => void {
  const t: any = target;
  const isVal = typeof t.value === "string";
  const {
    engine = getDefaultEngine(),
    ignoreMemory = createIgnoreMemory(),
    fieldRole = "generic",
    isSubmitKey: isSubmit = (e: KeyboardEventLike) => e.key === "Enter" && !(e.shiftKey || e.ctrlKey || e.metaKey || e.altKey),
    onSecretsDetected,
    onSensitiveFiles,
    rewriteOptions,
    interceptDrop,
    interceptEnter,
  } = options;
  const stop = (e: { preventDefault(): void; stopImmediatePropagation?(): void }) => {
    e.preventDefault();
    e.stopImmediatePropagation?.();
  };
  const G: any = globalThis;
  const has = (n: any) => !!t.contains?.(n);
  const getDoc = () => t.ownerDocument ?? G.document;
  const getSel = (doc: any) => (doc?.defaultView ?? doc)?.getSelection?.() ?? G.getSelection?.();
  const rSnap = (r: any) => [r.startContainer, r.startOffset, r.endContainer, r.endOffset];
  const curRange = (sel: any, noRoot?: boolean) => {
    const r = sel?.rangeCount ? sel.getRangeAt(0) : null;
    if (!r || !has(r.commonAncestorContainer)) return null;
    const rs = rSnap(r);
    return noRoot && rs[0] === t && rs[2] === t && rs[1] === rs[3] ? null : r.cloneRange();
  };
  const makeRange = (doc: any, segs: TextSeg[], s: number, e: number) => {
    const a = segs.find((x) => s >= x[1] && s <= x[2] - +(s !== e));
    const b = s === e ? a : segs.find((x) => e > x[1] && e <= x[2]);
    if (!a || !b || !doc?.createRange) return null;
    const r = doc.createRange();
    r.setStart(a[0], s - a[1]);
    r.setEnd(b[0], e - b[1]);
    return r;
  };
  const eq = (a: any[], b: any[]) => a.length === b.length && a.every((v, i) => v === b[i]);
  const readLive = (): [string, TextSeg[]] => (isVal ? [t.value, []] : readEditable(t));

  const dispatch = (source: "paste" | "enter", text: string, event: PasteEventLike | KeyboardEventLike, prev?: any) => {
    const [snapText, segs] = readLive();
    const isP = source === "paste";
    const body = isP ? text : snapText;
    if (!body) return;
    const matches = ignoreMemory.filterUnignored(body, engine.scan(body));
    if (!matches.length) return;
    if (prev === undefined) stop(event);
    const needSel = prev === false;
    let saved: any;
    if (isP) {
      if (isVal) {
        const s = t.selectionStart ?? t.value.length;
        saved = [s, t.selectionEnd ?? s];
      } else {
        const r = prev?.startContainer ? prev : curRange(getSel(getDoc()), prev !== undefined);
        if (r) {
          const rs = rSnap(r);
          const pos = (i: number) => {
            const g = segs.find((x) => x[0] === rs[i]);
            return g ? g[1] + rs[i + 1] : -1;
          };
          saved = [r, rs, pos(0), pos(2)];
        }
      }
    }
    const preview = rewriteMatches(body, matches, rewriteOptions);
    let done = false;
    onSecretsDetected({
      source,
      fieldRole,
      text: body,
      matches,
      preview,
      target,
      event,
      allowRaw: () => ignoreMemory.rememberMatches(body, matches),
      applyRewrite: (opts?: RewriteOptions): RewriteResult => {
        const [liveText, liveSegs] = readLive();
        const ceP = !isVal && isP;
        if (
          done ||
          liveText !== snapText ||
          (!isVal &&
            (segs.length !== liveSegs.length ||
              segs.some((x, i) => !eq(x, liveSegs[i])) ||
              (ceP && saved && !(has(saved[1][0]) && has(saved[1][2]) && eq(rSnap(saved[0]), saved[1])))))
        ) {
          if (!done) {
            done = true;
            const restored = ceP && liveText === snapText && saved && saved[2] >= 0 && saved[3] >= 0 ? makeRange(getDoc(), liveSegs, saved[2], saved[3]) : null;
            dispatch(source, body, event, restored ?? (ceP && (saved || needSel) ? false : true));
          }
          return rewriteMatches(liveText, []);
        }
        const doc = getDoc();
        const sel = getSel(doc);
        const pasteRange = ceP ? (saved ? saved[0] : curRange(sel, needSel)) : null;
        if (needSel && !pasteRange) return rewriteMatches(liveText, []);
        done = true;
        const res = opts ? rewriteMatches(body, matches, opts) : preview;
        const txt = res.rewritten;
        if (isVal) {
          if (isP) {
            const [s, e] = saved;
            if (t.setRangeText) t.setRangeText(txt, s, e, "end");
            else {
              t.value = t.value.slice(0, s) + txt + t.value.slice(e);
              t.selectionStart = t.selectionEnd = s + txt.length;
            }
          } else t.value = txt;
        } else {
          const put = (r: any, s: string) => {
            r.deleteContents();
            const n = doc.createTextNode(s);
            r.insertNode(n);
            return n;
          };
          if (isP && doc?.createTextNode && (pasteRange || t.appendChild)) {
            if (pasteRange) {
              pasteRange.setStartAfter(put(pasteRange, txt));
              pasteRange.collapse(true);
              sel?.removeAllRanges();
              sel?.addRange(pasteRange);
            } else t.appendChild(doc.createTextNode(txt));
          } else if (!isP && segs.length && doc?.createRange) {
            for (let i = res.replacements.length - 1; i >= 0; i--) {
              const { match: m, placeholder: ph } = res.replacements[i];
              const r = makeRange(doc, segs, m.start, m.end);
              if (r) put(r, ph);
            }
          } else if ("textContent" in t) t.textContent = (isP ? (t.textContent ?? "") : "") + txt;
        }
        if (G.Event) t.dispatchEvent?.(new Event("input", { bubbles: true }));
        return res;
      },
    });
  };

  const checkFiles = (files: ArrayLike<FileLike> | null | undefined, event: PasteEventLike | DropEventLike) => {
    const hits = onSensitiveFiles ? inspectSensitiveFiles(files, engine.rules) : [];
    if (!hits.length) return false;
    stop(event);
    onSensitiveFiles!(hits, event);
    return true;
  };

  const bindings: Array<[string, (e: any) => void]> = [
    ["paste", (e: PasteEventLike) => e.clipboardData && !checkFiles(e.clipboardData.files, e) && dispatch("paste", e.clipboardData.getData("text/plain"), e)],
  ];
  if (interceptDrop) bindings.push(["drop", (e: DropEventLike) => checkFiles(e.dataTransfer?.files, e)]);
  if (interceptEnter)
    bindings.push(["keydown", (e: KeyboardEventLike) => !isIMEComposingEvent(e) && isSubmit(e) && dispatch("enter", "", e)]);
  const bind = (m: "addEventListener" | "removeEventListener") => bindings.forEach(([ev, fn]) => t[m](ev, fn, true));
  bind("addEventListener");
  return () => bind("removeEventListener");
}
