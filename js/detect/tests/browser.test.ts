import { describe, expect, it, vi } from "vitest";
import {
  attachPasteInterceptor,
  createIgnoreMemory,
  extractSelection,
  inspectSensitiveFiles,
  isIMEComposingEvent,
  type EventTargetLike,
  type KeyboardEventLike,
  type PasteEventLike,
  type SecretInterceptContext,
} from "../src/index.js";

class MockEditorTarget implements EventTargetLike {
  value = "";
  selectionStart: number | null = 0;
  selectionEnd: number | null = 0;
  listeners = new Map<string, Array<{ fn: (e: any) => void; capture: boolean }>>();

  addEventListener(
    type: string,
    listener: (e: any) => void,
    options?: boolean | AddEventListenerOptions,
  ): void {
    const capture = typeof options === "boolean" ? options : Boolean(options?.capture);
    const list = this.listeners.get(type) ?? [];
    list.push({ fn: listener, capture });
    this.listeners.set(type, list);
  }

  removeEventListener(
    type: string,
    listener: (e: any) => void,
    options?: boolean | EventListenerOptions,
  ): void {
    const capture = typeof options === "boolean" ? options : Boolean(options?.capture);
    const list = this.listeners.get(type) ?? [];
    this.listeners.set(
      type,
      list.filter((item) => item.fn !== listener || item.capture !== capture),
    );
  }

  setRangeText(replacement: string, start?: number, end?: number): void {
    const s = start ?? this.value.length;
    const e = end ?? s;
    this.value = this.value.slice(0, s) + replacement + this.value.slice(e);
    this.selectionStart = s + replacement.length;
    this.selectionEnd = this.selectionStart;
  }

  emit(type: string, event: any): void {
    for (const entry of this.listeners.get(type) ?? []) {
      entry.fn(event);
    }
  }
}

describe("browser helpers", () => {
  it("detects .env, .pem, .key, and SSH key files on paste/drop", () => {
    const hits = inspectSensitiveFiles([
      { name: ".env" },
      { name: ".env.production" },
      { name: "certs/server.pem" },
      { name: "C:\\keys\\deploy.key" },
      { name: "id_ed25519" },
      { name: "README.md" },
      { name: "screenshot.png" },
    ]);
    expect(hits.map((h) => h.file.name)).toEqual([
      ".env",
      ".env.production",
      "certs/server.pem",
      "C:\\keys\\deploy.key",
      "id_ed25519",
    ]);
  });

  it("identifies IME composition events (isComposing / keyCode === 229)", () => {
    const base = { preventDefault: vi.fn() };
    expect(isIMEComposingEvent({ ...base, key: "Enter", isComposing: true })).toBe(true);
    expect(isIMEComposingEvent({ ...base, key: "Enter", keyCode: 229 })).toBe(true);
    expect(isIMEComposingEvent({ ...base, key: "Enter", which: 229 })).toBe(true);
    expect(isIMEComposingEvent({ ...base, key: "Enter", isComposing: false, keyCode: 13 })).toBe(
      false,
    );
  });

  it("intercepts capture-phase paste in both title and body fields, supports applyRewrite", () => {
    const titleInput = new MockEditorTarget();
    const detected: SecretInterceptContext[] = [];

    const detach = attachPasteInterceptor(titleInput, {
      fieldRole: "title",
      onSecretsDetected(ctx) {
        detected.push(ctx);
      },
    });

    // Registered in capture phase so interception fires before native paste / draft save.
    expect(titleInput.listeners.get("paste")?.[0].capture).toBe(true);

    const preventDefault = vi.fn();
    const stopImmediatePropagation = vi.fn();
    const pasteEvent: PasteEventLike = {
      clipboardData: {
        getData: () => "测试站密码：s3cr3t!99",
      },
      preventDefault,
      stopImmediatePropagation,
    };

    titleInput.emit("paste", pasteEvent);
    expect(preventDefault).toHaveBeenCalledTimes(1);
    expect(stopImmediatePropagation).toHaveBeenCalledTimes(1);
    expect(detected).toHaveLength(1);
    expect(detected[0].fieldRole).toBe("title");
    expect(detected[0].preview.rewritten).toBe("测试站密码：[凭据 $T1]");

    detected[0].applyRewrite({ handles: ["T12"] });
    expect(titleInput.value).toBe("测试站密码：[凭据 $T12]");

    detach();
    expect(titleInput.listeners.get("paste")).toHaveLength(0);
  });

  it("intercepts pasted .env/.pem/.key files before native attachment handling", () => {
    const bodyEditor = new MockEditorTarget();
    const onFiles = vi.fn();
    const onSecrets = vi.fn();

    attachPasteInterceptor(bodyEditor, {
      fieldRole: "body",
      interceptDrop: true,
      onSecretsDetected: onSecrets,
      onSensitiveFiles: onFiles,
    });

    const preventDefault = vi.fn();
    bodyEditor.emit("paste", {
      clipboardData: {
        getData: () => "",
        files: [{ name: ".env.local" }, { name: "tls.pem" }],
      },
      preventDefault,
      stopImmediatePropagation: vi.fn(),
    });

    expect(preventDefault).toHaveBeenCalledTimes(1);
    expect(onFiles).toHaveBeenCalledTimes(1);
    expect(onFiles.mock.calls[0][0]).toHaveLength(2);
    expect(onSecrets).not.toHaveBeenCalled();
  });

  it("skips IME Enter and remembers allowRaw fragment hash so Enter does not re-block", () => {
    const editor = new MockEditorTarget();
    const ignoreMemory = createIgnoreMemory();
    const detected: SecretInterceptContext[] = [];

    attachPasteInterceptor(editor, {
      fieldRole: "body",
      ignoreMemory,
      interceptEnter: true,
      onSecretsDetected(ctx) {
        detected.push(ctx);
      },
    });

    editor.value = "测试站密码：s3cr3t!99";

    // 1. IME composing Enter must NOT be intercepted.
    const imeEvent: KeyboardEventLike = {
      key: "Enter",
      isComposing: true,
      keyCode: 229,
      preventDefault: vi.fn(),
      stopImmediatePropagation: vi.fn(),
    };
    editor.emit("keydown", imeEvent);
    expect(imeEvent.preventDefault).not.toHaveBeenCalled();
    expect(detected).toHaveLength(0);

    // 2. Real Enter intercepts and user clicks "原样发送" (allowRaw).
    const firstEnter: KeyboardEventLike = {
      key: "Enter",
      isComposing: false,
      keyCode: 13,
      preventDefault: vi.fn(),
      stopImmediatePropagation: vi.fn(),
    };
    editor.emit("keydown", firstEnter);
    expect(firstEnter.preventDefault).toHaveBeenCalledTimes(1);
    expect(detected).toHaveLength(1);
    detected[0].allowRaw();
    expect(ignoreMemory.size).toBeGreaterThan(0);

    // 3. Pressing Enter again must NOT re-block the approved fragment.
    const secondEnter: KeyboardEventLike = {
      key: "Enter",
      isComposing: false,
      keyCode: 13,
      preventDefault: vi.fn(),
      stopImmediatePropagation: vi.fn(),
    };
    editor.emit("keydown", secondEnter);
    expect(secondEnter.preventDefault).not.toHaveBeenCalled();
    expect(detected).toHaveLength(1);
  });

  it("extracts manual selection from input/textarea and rejects surrogate splits", () => {
    const editor = new MockEditorTarget();
    editor.value = "pin: 1234";
    editor.selectionStart = 5;
    editor.selectionEnd = 9;
    expect(extractSelection(editor)).toEqual({ start: 5, end: 9, value: "1234" });

    editor.value = "🔑A";
    editor.selectionStart = 0;
    editor.selectionEnd = 1;
    expect(extractSelection(editor)).toBeNull();
    editor.selectionStart = 1;
    editor.selectionEnd = 2;
    expect(extractSelection(editor)).toBeNull();
    editor.selectionStart = 0;
    editor.selectionEnd = 2;
    expect(extractSelection(editor)).toEqual({ start: 0, end: 2, value: "🔑" });
  });

  it("keeps allowRaw lines intact and aligns default/custom handles to unignored matches only (paste & Enter)", () => {
    const lineA = "口令：s3cr3t!99";
    const lineB = "口令：Xy9#kL2m";

    // Path 1: Enter allowRaw(A) -> append B -> Enter
    {
      const editor = new MockEditorTarget();
      const ignoreMemory = createIgnoreMemory();
      const seen: SecretInterceptContext[] = [];
      attachPasteInterceptor(editor, {
        fieldRole: "body",
        ignoreMemory,
        interceptEnter: true,
        onSecretsDetected: (ctx) => seen.push(ctx),
      });

      editor.value = lineA;
      editor.emit("keydown", { key: "Enter", preventDefault: vi.fn(), stopImmediatePropagation: vi.fn() });
      expect(seen).toHaveLength(1);
      seen[0].allowRaw();

      editor.value = `${lineA}\n${lineB}`;
      editor.emit("keydown", { key: "Enter", preventDefault: vi.fn(), stopImmediatePropagation: vi.fn() });
      expect(seen).toHaveLength(2);
      expect(seen[1].matches.map((m) => m.value)).toEqual(["Xy9#kL2m"]);
      expect(seen[1].preview.rewritten).toBe(`${lineA}\n口令：[凭据 $T1]`);
      expect(seen[1].preview.replacements.map((r) => r.handle)).toEqual(["T1"]);

      const res = seen[1].applyRewrite({ handles: ["T9"] });
      expect(res.rewritten).toBe(`${lineA}\n口令：[凭据 $T9]`);
      expect(res.matches.map((m) => m.value)).toEqual(["Xy9#kL2m"]);
      expect(res.replacements.map((r) => r.handle)).toEqual(["T9"]);
      expect(editor.value).toBe(`${lineA}\n口令：[凭据 $T9]`);
    }

    // Path 2: Paste allowRaw(A) -> paste A + B in same session (custom handles & startIndex)
    {
      const editor = new MockEditorTarget();
      editor.value = "前缀\n";
      editor.selectionStart = editor.value.length;
      editor.selectionEnd = editor.value.length;
      const ignoreMemory = createIgnoreMemory();
      const seen: SecretInterceptContext[] = [];
      attachPasteInterceptor(editor, {
        fieldRole: "body",
        ignoreMemory,
        rewriteOptions: { startIndex: 3 },
        onSecretsDetected: (ctx) => seen.push(ctx),
      });

      editor.emit("paste", {
        clipboardData: { getData: () => lineA },
        preventDefault: vi.fn(),
        stopImmediatePropagation: vi.fn(),
      });
      seen[0].allowRaw();

      editor.emit("paste", {
        clipboardData: { getData: () => `${lineA}\n${lineB}` },
        preventDefault: vi.fn(),
        stopImmediatePropagation: vi.fn(),
      });
      expect(seen).toHaveLength(2);
      expect(seen[1].matches.map((m) => m.value)).toEqual(["Xy9#kL2m"]);
      expect(seen[1].preview.rewritten).toBe(`${lineA}\n口令：[凭据 $T3]`);

      // Simulate selection moving away before user clicks "转为临时凭据"
      editor.selectionStart = 0;
      editor.selectionEnd = 0;
      const res = seen[1].applyRewrite({ handles: ["T9"] });
      expect(res.rewritten).toBe(`${lineA}\n口令：[凭据 $T9]`);
      expect(editor.value).toBe(`前缀\n${lineA}\n口令：[凭据 $T9]`);
    }
  });

  it("preserves surrounding content and rich formatting in contenteditable on paste and Enter", () => {
    // Minimal DOM-spec Text/Element/Range/Selection harness mirroring Chromium Range semantics.
    class FakeNode {
      parentNode: FakeElement | null = null;
      childNodes: FakeNode[] = [];
      constructor(public nodeType: number, public nodeName: string) {}
      get textContent(): string {
        return this.childNodes.map((c) => c.textContent).join("");
      }
      set textContent(v: string) {
        this.childNodes = v ? [new FakeText(v)] : [];
        for (const c of this.childNodes) c.parentNode = this as unknown as FakeElement;
      }
      contains(other: FakeNode | null): boolean {
        for (let cur = other; cur; cur = cur.parentNode) if (cur === this) return true;
        return false;
      }
    }
    class FakeText extends FakeNode {
      constructor(public nodeValue: string) {
        super(3, "#text");
      }
      override get textContent(): string {
        return this.nodeValue;
      }
      override set textContent(v: string) {
        this.nodeValue = v;
      }
      splitText(offset: number): FakeText {
        const tail = new FakeText(this.nodeValue.slice(offset));
        this.nodeValue = this.nodeValue.slice(0, offset);
        const p = this.parentNode!;
        const idx = p.childNodes.indexOf(this);
        tail.parentNode = p;
        p.childNodes.splice(idx + 1, 0, tail);
        return tail;
      }
    }
    class FakeElement extends FakeNode implements EventTargetLike {
      listeners = new Map<string, Array<{ fn: (e: any) => void; capture: boolean }>>();
      constructor(tag: string, public ownerDocument: FakeDocument) {
        super(1, tag.toUpperCase());
      }
      appendChild<T extends FakeNode>(child: T): T {
        child.parentNode = this;
        this.childNodes.push(child);
        return child;
      }
      addEventListener(type: string, fn: (e: any) => void, opts?: boolean | AddEventListenerOptions): void {
        const capture = typeof opts === "boolean" ? opts : Boolean(opts?.capture);
        (this.listeners.get(type) ?? (this.listeners.set(type, []), this.listeners.get(type)!)).push({ fn, capture });
      }
      removeEventListener(type: string, fn: (e: any) => void, opts?: boolean | EventListenerOptions): void {
        const capture = typeof opts === "boolean" ? opts : Boolean(opts?.capture);
        this.listeners.set(type, (this.listeners.get(type) ?? []).filter((x) => x.fn !== fn || x.capture !== capture));
      }
      emit(type: string, ev: any): void {
        for (const entry of this.listeners.get(type) ?? []) entry.fn(ev);
      }
      toHTML(): string {
        return this.childNodes
          .map((c) => (c instanceof FakeText ? c.nodeValue : `<${c.nodeName.toLowerCase()}>${(c as FakeElement).toHTML()}</${c.nodeName.toLowerCase()}>`))
          .join("");
      }
    }
    class FakeRange {
      startContainer: FakeNode;
      startOffset: number;
      endContainer: FakeNode;
      endOffset: number;
      constructor(s: FakeNode, so: number, e: FakeNode = s, eo: number = so) {
        this.startContainer = s;
        this.startOffset = so;
        this.endContainer = e;
        this.endOffset = eo;
      }
      get commonAncestorContainer(): FakeNode {
        for (let cur: FakeNode | null = this.startContainer; cur; cur = cur.parentNode) {
          if (cur.contains(this.endContainer)) return cur;
        }
        return this.startContainer;
      }
      setStart(n: FakeNode, o: number): void {
        this.startContainer = n;
        this.startOffset = o;
      }
      setEnd(n: FakeNode, o: number): void {
        this.endContainer = n;
        this.endOffset = o;
      }
      setStartAfter(n: FakeNode): void {
        const p = n.parentNode!;
        this.startContainer = p;
        this.startOffset = p.childNodes.indexOf(n) + 1;
      }
      collapse(toStart = false): void {
        if (toStart) {
          this.endContainer = this.startContainer;
          this.endOffset = this.startOffset;
        } else {
          this.startContainer = this.endContainer;
          this.startOffset = this.endOffset;
        }
      }
      cloneRange(): FakeRange {
        return new FakeRange(this.startContainer, this.startOffset, this.endContainer, this.endOffset);
      }
      deleteContents(): void {
        if (this.startContainer === this.endContainer && this.startContainer instanceof FakeText) {
          const t = this.startContainer;
          t.nodeValue = t.nodeValue.slice(0, this.startOffset) + t.nodeValue.slice(this.endOffset);
          this.endOffset = this.startOffset;
          return;
        }
        if (this.startContainer instanceof FakeText && this.endContainer instanceof FakeText && this.startContainer.parentNode === this.endContainer.parentNode) {
          const p = this.startContainer.parentNode!;
          const sIdx = p.childNodes.indexOf(this.startContainer);
          const eIdx = p.childNodes.indexOf(this.endContainer);
          this.startContainer.nodeValue = this.startContainer.nodeValue.slice(0, this.startOffset);
          this.endContainer.nodeValue = this.endContainer.nodeValue.slice(this.endOffset);
          p.childNodes.splice(sIdx + 1, eIdx - sIdx - 1);
          this.endContainer = this.startContainer;
          this.endOffset = this.startOffset;
        }
      }
      insertNode(node: FakeNode): void {
        if (this.startContainer instanceof FakeText) {
          const t = this.startContainer;
          const tail = t.splitText(this.startOffset);
          const p = t.parentNode!;
          const idx = p.childNodes.indexOf(tail);
          node.parentNode = p;
          p.childNodes.splice(idx, 0, node);
          return;
        }
        const p = this.startContainer as FakeElement;
        node.parentNode = p;
        p.childNodes.splice(this.startOffset, 0, node);
      }
    }
    class FakeSelection {
      ranges: FakeRange[] = [];
      get rangeCount(): number {
        return this.ranges.length;
      }
      getRangeAt(i: number): FakeRange {
        return this.ranges[i];
      }
      removeAllRanges(): void {
        this.ranges = [];
      }
      addRange(r: FakeRange): void {
        this.ranges = [r];
      }
    }
    class FakeDocument {
      sel = new FakeSelection();
      defaultView = { getSelection: () => this.sel };
      createTextNode(s: string): FakeText {
        return new FakeText(s);
      }
      createRange(): FakeRange {
        return new FakeRange(new FakeText(""), 0);
      }
    }

    const doc = new FakeDocument();
    const editor = new FakeElement("div", doc);
    const p1 = editor.appendChild(new FakeElement("p", doc));
    p1.appendChild(new FakeText("前文 "));
    const bold = p1.appendChild(new FakeElement("b", doc));
    const boldText = bold.appendChild(new FakeText("加粗中间"));
    p1.appendChild(new FakeText(" 后文"));

    // Place caret in the middle of <b>加粗|中间</b>
    doc.sel.addRange(new FakeRange(boldText, 2, boldText, 2));

    const ignoreMemory = createIgnoreMemory();
    const seen: SecretInterceptContext[] = [];
    attachPasteInterceptor(editor, {
      fieldRole: "body",
      ignoreMemory,
      interceptEnter: true,
      onSecretsDetected: (ctx) => seen.push(ctx),
    });

    // 1. Paste in middle of contenteditable, then simulate focus moving away before applyRewrite()
    editor.emit("paste", {
      clipboardData: { getData: () => "测试站密码：s3cr3t!99" },
      preventDefault: vi.fn(),
      stopImmediatePropagation: vi.fn(),
    });
    expect(seen).toHaveLength(1);
    doc.sel.removeAllRanges(); // focus moved to preview bar button
    seen[0].applyRewrite();
    expect(editor.toHTML()).toBe("<p>前文 <b>加粗测试站密码：[凭据 $T1]中间</b> 后文</p>");

    // 2. Append two block lines (A allowed raw, B new secret) and press Enter: preserves <b> and A, rewrites only B
    const pA = editor.appendChild(new FakeElement("div", doc));
    pA.appendChild(new FakeText("口令：s3cr3t!99"));
    editor.emit("keydown", { key: "Enter", preventDefault: vi.fn(), stopImmediatePropagation: vi.fn() });
    expect(seen).toHaveLength(2);
    seen[1].allowRaw();

    const pB = editor.appendChild(new FakeElement("div", doc));
    pB.appendChild(new FakeText("口令：Xy9#kL2m"));
    editor.emit("keydown", { key: "Enter", preventDefault: vi.fn(), stopImmediatePropagation: vi.fn() });
    expect(seen).toHaveLength(3);
    expect(seen[2].matches.map((m) => m.value)).toEqual(["Xy9#kL2m"]);
    seen[2].applyRewrite({ handles: ["T9"] });
    expect(editor.toHTML()).toBe(
      "<p>前文 <b>加粗测试站密码：[凭据 $T1]中间</b> 后文</p><div>口令：s3cr3t!99</div><div>口令：[凭据 $T9]</div>",
    );

    // 3. Stale snapshot checks on contenteditable Enter:
    // 3a. Edit text in-place before applyRewrite(): must NOT corrupt text or claim rewritten; re-triggers fresh preview.
    const ce2 = new FakeElement("div", doc);
    const tNode = ce2.appendChild(new FakeText("口令：123456"));
    const seen2: SecretInterceptContext[] = [];
    attachPasteInterceptor(ce2, {
      fieldRole: "body",
      interceptEnter: true,
      onSecretsDetected: (ctx) => seen2.push(ctx),
    });
    const enterEv = { key: "Enter", preventDefault: vi.fn(), stopImmediatePropagation: vi.fn() };
    ce2.emit("keydown", enterEv);
    expect(seen2).toHaveLength(1);
    expect(enterEv.preventDefault).toHaveBeenCalledTimes(1);

    tNode.nodeValue = "xy口令：123456";
    const staleRes = seen2[0].applyRewrite();
    expect(ce2.textContent).toBe("xy口令：123456");
    expect(staleRes.rewritten).toBe("xy口令：123456");
    expect(staleRes.matches).toHaveLength(0);
    expect(seen2).toHaveLength(2);
    expect(seen2[1].preview.rewritten).toBe("xy口令：[凭据 $T1]");
    expect(enterEv.preventDefault).toHaveBeenCalledTimes(1);

    // 3b. Rebuild DOM nodes with identical text before confirming fresh preview: must NOT throw HierarchyRequestError.
    tNode.parentNode = null;
    ce2.childNodes = [];
    const rebuilt = ce2.appendChild(new FakeText("xy口令：123456"));
    expect(ce2.contains(tNode)).toBe(false);
    expect(ce2.contains(rebuilt)).toBe(true);
    const rebuildRes = seen2[1].applyRewrite();
    expect(ce2.textContent).toBe("xy口令：123456");
    expect(rebuildRes.matches).toHaveLength(0);
    expect(seen2).toHaveLength(3);

    // Confirming fresh preview after rebuild rewrites cleanly, and duplicate call is an idempotent no-op.
    const okRes = seen2[2].applyRewrite();
    expect(okRes.rewritten).toBe("xy口令：[凭据 $T1]");
    expect(ce2.textContent).toBe("xy口令：[凭据 $T1]");
    const dupRes = seen2[2].applyRewrite();
    expect(dupRes.matches).toHaveLength(0);
    expect(seen2).toHaveLength(3);

    // 3c. Secret removed before confirm: returns no-op without re-prompting.
    const ce3 = new FakeElement("div", doc);
    const n3 = ce3.appendChild(new FakeText("口令：123456"));
    const seen3: SecretInterceptContext[] = [];
    attachPasteInterceptor(ce3, { fieldRole: "body", interceptEnter: true, onSecretsDetected: (ctx) => seen3.push(ctx) });
    ce3.emit("keydown", { key: "Enter", preventDefault: vi.fn(), stopImmediatePropagation: vi.fn() });
    expect(seen3).toHaveLength(1);
    n3.nodeValue = "口令：已清除";
    const clearedRes = seen3[0].applyRewrite();
    expect(ce3.textContent).toBe("口令：已清除");
    expect(clearedRes.matches).toHaveLength(0);
    expect(seen3).toHaveLength(1);

    // 3d. contenteditable paste stale snapshot (text edited + saved range detached): preserves edits & re-previews.
    const ce4 = new FakeElement("div", doc);
    const n4 = ce4.appendChild(new FakeText("hello"));
    doc.sel.addRange(new FakeRange(n4, 5, n4, 5));
    const seen4: SecretInterceptContext[] = [];
    attachPasteInterceptor(ce4, { fieldRole: "body", onSecretsDetected: (ctx) => seen4.push(ctx) });
    ce4.emit("paste", {
      clipboardData: { getData: () => "口令：123456" },
      preventDefault: vi.fn(),
      stopImmediatePropagation: vi.fn(),
    });
    expect(seen4).toHaveLength(1);
    n4.parentNode = null;
    ce4.childNodes = [];
    const n4New = ce4.appendChild(new FakeText("hello "));
    doc.sel.addRange(new FakeRange(n4New, 6, n4New, 6));
    const pasteStale = seen4[0].applyRewrite();
    expect(ce4.textContent).toBe("hello ");
    expect(pasteStale.matches).toHaveLength(0);
    expect(seen4).toHaveLength(2);
    seen4[1].applyRewrite();
    expect(ce4.textContent).toBe("hello 口令：[凭据 $T1]");

    // 3e. Same-text DOM rebuild on contenteditable paste where live Range collapses to root (el, 0, el, 0):
    // must NOT insert at root, must NOT fire input, must return 0 matches and re-preview.
    const ce5 = new FakeElement("div", doc);
    const b5 = ce5.appendChild(new FakeElement("b", doc));
    const b5Text = b5.appendChild(new FakeText("pqrs"));
    const i5 = ce5.appendChild(new FakeElement("i", doc));
    i5.appendChild(new FakeText("ok"));
    const origRange5 = new FakeRange(b5Text, 1, b5Text, 3); // "qr"
    doc.sel.addRange(origRange5);
    const seen5: SecretInterceptContext[] = [];
    let inputEvents5 = 0;
    (ce5 as any).dispatchEvent = () => {
      inputEvents5++;
      return true;
    };
    attachPasteInterceptor(ce5, { fieldRole: "body", onSecretsDetected: (ctx) => seen5.push(ctx) });
    ce5.emit("paste", {
      clipboardData: { getData: () => "口令：123456" },
      preventDefault: vi.fn(),
      stopImmediatePropagation: vi.fn(),
    });
    expect(seen5).toHaveLength(1);
    // Simulate Chromium el.innerHTML = el.innerHTML rebuilding child nodes with identical text
    b5.parentNode = null;
    i5.parentNode = null;
    ce5.childNodes = [];
    const b5New = ce5.appendChild(new FakeElement("b", doc));
    b5New.appendChild(new FakeText("pqrs"));
    const i5New = ce5.appendChild(new FakeElement("i", doc));
    i5New.appendChild(new FakeText("ok"));
    doc.sel.removeAllRanges();
    const res5 = seen5[0].applyRewrite();
    expect(ce5.toHTML()).toBe("<b>pqrs</b><i>ok</i>");
    expect(inputEvents5).toBe(0);
    expect(res5.matches).toHaveLength(0);
    expect(seen5).toHaveLength(2);

    // Confirming the auto re-preview WITHOUT re-selecting restores verified [1,3] ("qr") cleanly!
    const res5b = seen5[1].applyRewrite();
    expect(ce5.toHTML()).toBe("<b>p口令：[凭据 $T1]s</b><i>ok</i>");
    expect(inputEvents5).toBe(1);
    expect(res5b.matches).toHaveLength(1);

    // 3e-2. When liveText changed and selection was blurred (cannot restore original range),
    // confirming re-preview without re-selecting refuses blind insertion at root/end.
    const ce5c = new FakeElement("div", doc);
    const b5c = ce5c.appendChild(new FakeElement("b", doc));
    const b5cText = b5c.appendChild(new FakeText("pqrs"));
    doc.sel.addRange(new FakeRange(b5cText, 1, b5cText, 3));
    const seen5c: SecretInterceptContext[] = [];
    let inputEvents5c = 0;
    (ce5c as any).dispatchEvent = () => {
      inputEvents5c++;
      return true;
    };
    attachPasteInterceptor(ce5c, { fieldRole: "body", onSecretsDetected: (ctx) => seen5c.push(ctx) });
    ce5c.emit("paste", {
      clipboardData: { getData: () => "口令：123456" },
      preventDefault: vi.fn(),
      stopImmediatePropagation: vi.fn(),
    });
    b5cText.nodeValue = "xyz";
    doc.sel.removeAllRanges();
    expect(seen5c[0].applyRewrite().matches).toHaveLength(0);
    expect(seen5c).toHaveLength(2);
    expect(seen5c[1].applyRewrite().matches).toHaveLength(0);
    expect(ce5c.toHTML()).toBe("<b>xyz</b>");
    expect(inputEvents5c).toBe(0);

    // 3f. Same-node in-place mutation collapsing Range offsets without changing textContent or node refs:
    const ce6 = new FakeElement("div", doc);
    const b6 = ce6.appendChild(new FakeElement("b", doc));
    const b6Text = b6.appendChild(new FakeText("pqrs"));
    const liveRanges6: FakeRange[] = [];
    const origRange6 = new FakeRange(b6Text, 1, b6Text, 3);
    const origClone = origRange6.cloneRange.bind(origRange6);
    origRange6.cloneRange = () => {
      const c = origClone();
      liveRanges6.push(c);
      return c;
    };
    doc.sel.addRange(origRange6);
    const seen6: SecretInterceptContext[] = [];
    attachPasteInterceptor(ce6, { fieldRole: "body", onSecretsDetected: (ctx) => seen6.push(ctx) });
    ce6.emit("paste", {
      clipboardData: { getData: () => "口令：123456" },
      preventDefault: vi.fn(),
      stopImmediatePropagation: vi.fn(),
    });
    expect(seen6).toHaveLength(1);
    // Simulate live Range drift (e.g. replaceData(0, 4, "pqrs") collapsing live range to 0..0)
    for (const r of liveRanges6) {
      r.startOffset = 0;
      r.endOffset = 0;
    }
    const res6 = seen6[0].applyRewrite();
    expect(ce6.toHTML()).toBe("<b>pqrs</b>");
    expect(res6.matches).toHaveLength(0);
    expect(seen6).toHaveLength(2);

    // 3g. Same-text splitText on contenteditable Enter: segment count changes -> stale -> re-previews cleanly
    const ce7 = new FakeElement("div", doc);
    const n7 = ce7.appendChild(new FakeText("口令：123456"));
    const seen7: SecretInterceptContext[] = [];
    attachPasteInterceptor(ce7, { fieldRole: "body", interceptEnter: true, onSecretsDetected: (ctx) => seen7.push(ctx) });
    ce7.emit("keydown", { key: "Enter", preventDefault: vi.fn(), stopImmediatePropagation: vi.fn() });
    expect(seen7).toHaveLength(1);
    n7.splitText(3); // same textContent "口令：123456", now 2 text nodes
    const res7 = seen7[0].applyRewrite();
    expect(res7.matches).toHaveLength(0);
    expect(ce7.textContent).toBe("口令：123456");
    expect(seen7).toHaveLength(2);
    seen7[1].applyRewrite();
    expect(ce7.textContent).toBe("口令：[凭据 $T1]");
  });

  it("validates stale snapshots for input/textarea on both paste and Enter without losing edits", () => {
    // Enter path
    const ta = new MockEditorTarget();
    ta.value = "口令：123456";
    const seenEnter: SecretInterceptContext[] = [];
    attachPasteInterceptor(ta, { fieldRole: "body", interceptEnter: true, onSecretsDetected: (ctx) => seenEnter.push(ctx) });
    ta.emit("keydown", { key: "Enter", preventDefault: vi.fn(), stopImmediatePropagation: vi.fn() });
    expect(seenEnter).toHaveLength(1);

    ta.value = "xy口令：123456";
    const staleEnter = seenEnter[0].applyRewrite();
    expect(ta.value).toBe("xy口令：123456");
    expect(staleEnter.matches).toHaveLength(0);
    expect(seenEnter).toHaveLength(2);
    expect(seenEnter[1].preview.rewritten).toBe("xy口令：[凭据 $T1]");

    seenEnter[1].applyRewrite();
    expect(ta.value).toBe("xy口令：[凭据 $T1]");

    // Paste path
    const inp = new MockEditorTarget();
    inp.value = "prefix suffix";
    inp.selectionStart = 7;
    inp.selectionEnd = 7;
    const seenPaste: SecretInterceptContext[] = [];
    attachPasteInterceptor(inp, { fieldRole: "title", onSecretsDetected: (ctx) => seenPaste.push(ctx) });
    inp.emit("paste", {
      clipboardData: { getData: () => "口令：123456" },
      preventDefault: vi.fn(),
      stopImmediatePropagation: vi.fn(),
    });
    expect(seenPaste).toHaveLength(1);

    inp.value = "xy prefix suffix";
    inp.selectionStart = 10;
    inp.selectionEnd = 10;
    const stalePaste = seenPaste[0].applyRewrite();
    expect(inp.value).toBe("xy prefix suffix");
    expect(stalePaste.matches).toHaveLength(0);
    expect(seenPaste).toHaveLength(2);

    seenPaste[1].applyRewrite();
    expect(inp.value).toBe("xy prefix 口令：[凭据 $T1]suffix");
  });
});
