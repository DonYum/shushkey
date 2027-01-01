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
    expect(detected[0].preview.rewritten).toBe("测试站密码：[secret $T1]");

    detected[0].applyRewrite({ handles: ["T12"] });
    expect(titleInput.value).toBe("测试站密码：[secret $T12]");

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

    // 2. Real Enter intercepts and user clicks "Send as-is" (allowRaw).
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

  it("extracts manual selection from input/textarea", () => {
    const editor = new MockEditorTarget();
    editor.value = "pin: 1234";
    editor.selectionStart = 5;
    editor.selectionEnd = 9;
    expect(extractSelection(editor)).toEqual({ start: 5, end: 9, value: "1234" });
  });
});
