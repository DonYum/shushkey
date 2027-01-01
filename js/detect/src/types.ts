export type Layer = "L1" | "L2" | "L3";

export type Kind = "password" | "api_key" | "env" | "ssh_key" | "generic";

export interface Match {
  ruleId: string;
  layer: Layer;
  kind: Kind;
  label: string;
  value: string;
  /** UTF-16 code unit start offset (native JS String.prototype.slice & DOM selectionStart). */
  start: number;
  /** UTF-16 code unit end offset (native JS String.prototype.slice & DOM selectionEnd). */
  end: number;
  /** UTF-8 byte start offset (identical to Go detect.Match.Start). */
  byteStart: number;
  /** UTF-8 byte end offset (identical to Go detect.Match.End). */
  byteEnd: number;
  /** Code-aware character-pair randomness score in [0, 1]. */
  score: number;
}

export type PlaceholderFn = (handle: string, match: Match) => string;

export interface RewriteOptions {
  /** Starting handle index when `handles` is omitted (default: 1 -> T1, T2, ...). */
  startIndex?: number;
  /** Explicit handles in match order (e.g. server-assigned monotonic handles). */
  handles?: string[];
  /** Custom placeholder formatter. Defaults to `[secret $${handle}]`. */
  placeholder?: PlaceholderFn;
}

export interface Replacement {
  handle: string;
  placeholder: string;
  match: Match;
}

export interface RewriteResult {
  original: string;
  rewritten: string;
  matches: Match[];
  replacements: Replacement[];
}

export interface ManualRangeOptions {
  handle?: string;
  label?: string;
  kind?: Kind;
  placeholder?: PlaceholderFn;
}

export interface LimitsConfig {
  max_input_bytes: number;
  max_line_length: number;
  max_pem_length: number;
  max_matches: number;
}

export interface PreprocessingConfig {
  zero_width_chars: string[];
}

export interface L1Rule {
  id: string;
  kind: Kind;
  default_label: string;
  match_mode: "regex" | "pem";
  pattern?: string;
  literal_hint?: string;
  literal_hints?: string[];
  capture_group?: number;
  boundary_mode?: "token" | "none";
  min_len?: number;
  max_len?: number;
  require_digit?: boolean;
  require_alpha?: boolean;
  exclude_suffixes?: string[];
  exclude_exact?: string[];
}

export interface L2Config {
  password_keywords_zh: string[];
  secret_keywords_zh: string[];
  paired_keywords_zh: string[];
  password_keywords_en: string[];
  secret_keywords_en: string[];
  paired_keywords_en: string[];
  env_key_keywords: string[];
  env_key_ignore_suffixes: string[];
  min_value_length: number;
  max_value_length: number;
}

export interface L3Config {
  min_score: number;
  l2_direct_score: number;
  chinese_password_min_digits: number;
  chinese_password_max_digits: number;
  min_unique_chars: number;
  common_english_bigrams: string;
}

export interface AllowlistConfig {
  exact_values: string[];
  type_annotations: string[];
  algorithm_values: string[];
  value_patterns: string[];
  exclusion_span_patterns: string[];
}

export interface SensitiveFilePatterns {
  exact_names: string[];
  prefixes: string[];
  extensions: string[];
}

export interface RuleSet {
  version: string;
  limits: LimitsConfig;
  preprocessing: PreprocessingConfig;
  l1_rules: L1Rule[];
  l2_config: L2Config;
  l3_config: L3Config;
  allowlist: AllowlistConfig;
  sensitive_file_patterns: SensitiveFilePatterns;
}

export interface DetectEngine {
  readonly rules: RuleSet;
  scan(input: string): Match[];
  rewrite(input: string, options?: RewriteOptions): RewriteResult;
  rewriteRange(input: string, start: number, end: number, options?: ManualRangeOptions): RewriteResult;
  scoreRandomness(value: string): number;
}

export interface FileLike {
  name: string;
  size?: number;
  type?: string;
}

export interface SensitiveFileMatch {
  file: FileLike;
  reason: "exact_name" | "prefix" | "extension";
  matchedRule: string;
}

export interface KeyboardEventLike {
  key?: string;
  code?: string;
  keyCode?: number;
  which?: number;
  isComposing?: boolean;
  shiftKey?: boolean;
  ctrlKey?: boolean;
  metaKey?: boolean;
  altKey?: boolean;
  preventDefault(): void;
  stopImmediatePropagation?(): void;
}

export interface ClipboardDataLike {
  getData(format: string): string;
  files?: ArrayLike<FileLike> | null;
}

export interface PasteEventLike {
  clipboardData?: ClipboardDataLike | null;
  preventDefault(): void;
  stopImmediatePropagation?(): void;
}

export interface DropEventLike {
  dataTransfer?: { files?: ArrayLike<FileLike> | null } | null;
  preventDefault(): void;
  stopImmediatePropagation?(): void;
}

export interface TextInputLike {
  value?: string;
  textContent?: string | null;
  selectionStart?: number | null;
  selectionEnd?: number | null;
  setRangeText?(
    replacement: string,
    start?: number,
    end?: number,
    selectMode?: "select" | "start" | "end" | "preserve",
  ): void;
  dispatchEvent?(event: Event): boolean;
}

export interface EventTargetLike extends TextInputLike {
  addEventListener(type: string, listener: (event: any) => void, options?: boolean | AddEventListenerOptions): void;
  removeEventListener(type: string, listener: (event: any) => void, options?: boolean | EventListenerOptions): void;
}

export interface SessionIgnoreMemory {
  /** Hash and record a fragment the user explicitly chose to send raw in this editing session. */
  remember(fragment: string): string;
  /** Remember multiple matched values (or full text) at once. */
  rememberMatches(text: string, matches: Match[]): void;
  /** Returns true if the exact fragment hash was already approved to send raw. */
  isIgnored(fragment: string): boolean;
  /** Filters out matches that were already approved as raw in the current editing session. */
  filterUnignored(text: string, matches: Match[]): Match[];
  /** Clears all remembered hashes (e.g. after message send or editor reset). */
  clear(): void;
  /** Returns number of remembered hashes. */
  readonly size: number;
}

export interface SecretInterceptContext {
  source: "paste" | "enter";
  fieldRole: "title" | "body" | "generic";
  text: string;
  matches: Match[];
  preview: RewriteResult;
  target: EventTargetLike;
  event: PasteEventLike | KeyboardEventLike;
  /** Records the fragment hash in session ignore memory so pressing Enter won't re-block. */
  allowRaw(): void;
  /** Applies the rewritten placeholder text into a standard input/textarea target. */
  applyRewrite(options?: RewriteOptions): RewriteResult;
}

export interface PasteInterceptorOptions {
  /** Role of the target editor (title input, comment/body editor, etc.). */
  fieldRole?: "title" | "body" | "generic";
  /** Custom engine instance (defaults to the synchronous built-in engine). */
  engine?: DetectEngine;
  /** Shared session ignore memory across paste and Enter events. */
  ignoreMemory?: SessionIgnoreMemory;
  /** Optional rewrite options for generating the preview (e.g. monotonic startIndex). */
  rewriteOptions?: RewriteOptions;
  /** Also intercept Enter keydown (skipping IME composition & already-approved fragments). */
  interceptEnter?: boolean;
  /** Also intercept drag-and-drop of sensitive files (.env/.pem/.key). */
  interceptDrop?: boolean;
  /** Predicate to decide whether a keydown event triggers submit (default: bare Enter without Shift/Ctrl/Meta/Alt). */
  isSubmitKey?: (event: KeyboardEventLike) => boolean;
  /** Called immediately when unignored secrets are detected before native insertion/submit. */
  onSecretsDetected(ctx: SecretInterceptContext): void;
  /** Called when sensitive files (.env/.pem/.key) are pasted or dropped. */
  onSensitiveFiles?: (files: SensitiveFileMatch[], event: PasteEventLike | DropEventLike) => void;
}
