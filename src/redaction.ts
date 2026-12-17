import {
  classificationOf,
  isClassified,
  reveal,
  type DataClassification,
} from "./classification";
import {
  applyDetectionsToString,
  collectStringDetections,
  type StringDetectionOptions,
} from "./detectors/engine";
import type { StringDetection, StringDetector } from "./detectors/types";

export type { StringDetection, StringDetector } from "./detectors/types";

/** Options for {@linkcode redact}, {@linkcode redactText} and {@linkcode safeJsonStringify}. */
export type RedactOptions = Readonly<{
  /**
   * If true, redact values for suspicious keys even if they aren't classified.
   * Defaults to true.
   */
  guessByKey?: boolean;
  /**
   * If true, redact suspicious string values even when keys are not suspicious.
   * Defaults to true.
   */
  guessByValue?: boolean;
  /**
   * Additional string detectors (for custom heuristics, NER, ML models, etc).
   * Detectors return match ranges to mask in text.
   */
  stringDetectors?: readonly StringDetector[];
  /**
   * If false, disables the built-in rule-based value detector.
   * Defaults to true.
   */
  useDefaultValueDetector?: boolean;
  /**
   * Minimum confidence for detections from string detectors.
   * Defaults to 0.
   */
  minDetectionConfidence?: number;
  /**
   * Placeholder format for redacted values.
   * Defaults to "[REDACTED:<kind>]".
   */
  placeholder?: (kind: DataClassification | "unknown") => string;
  /**
   * Max depth to traverse to avoid pathological structures.
   * Defaults to 25.
   */
  maxDepth?: number;
}> &
  StringDetectionOptions;

const DEFAULT_SUSPICIOUS_KEY =
  /pass(word)?|pwd|secret|token|api[_-]?key|auth|bearer|cookie|session|private[_-]?key|ssh|credential/i;
const REDACTED_PLACEHOLDER_RE = /\[REDACTED:[^\]]+\]/;

function defaultPlaceholder(kind: DataClassification | "unknown"): string {
  return `[REDACTED:${kind}]`;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return (
    typeof value === "object" &&
    value !== null &&
    (Object.getPrototypeOf(value) === Object.prototype ||
      Object.getPrototypeOf(value) === null)
  );
}

/**
 * Returns a deep copy of `value` with classified values and suspicious data masked.
 *
 * Classified values, values under suspicious keys (such as `password` or `token`)
 * and strings that look like secrets are replaced by a placeholder such as
 * `[REDACTED:secret]`. The input is never mutated.
 *
 * ```ts
 * console.log(redact({ user: "ann", password: secretText("hunter2") }));
 * ```
 *
 * @param value Any value, including nested objects and arrays.
 * @param options Redaction settings.
 * @returns A redacted copy with the same shape as the input.
 */
export function redact<T>(value: T, options?: RedactOptions): T {
  const guessByKey = options?.guessByKey ?? true;
  const guessByValue = options?.guessByValue ?? true;
  const placeholder = options?.placeholder ?? defaultPlaceholder;
  const maxDepth = options?.maxDepth ?? 25;

  const seen = new WeakMap<object, unknown>();

  const walk = (v: unknown, depth: number, keyHint?: string): unknown => {
    if (depth > maxDepth) return placeholder("unknown");

    const kind = classificationOf(v);
    if (kind) {
      if (kind === "public" && isClassified(v)) return reveal(v);
      return placeholder(kind);
    }

    if (guessByKey && keyHint && DEFAULT_SUSPICIOUS_KEY.test(keyHint)) {
      // If the value is classified we already handled it above.
      // For suspicious keys, redact primitive values immediately, but still traverse objects/arrays
      // so we can preserve structure and redact nested classified fields with accurate kinds.
      if (v === null) return placeholder("unknown");
      const t = typeof v;
      if (
        t === "string" ||
        t === "number" ||
        t === "boolean" ||
        t === "bigint"
      ) {
        if (t === "string") {
          const stringValue = v as string;
          if (REDACTED_PLACEHOLDER_RE.test(stringValue)) return stringValue;
        }
        return placeholder("unknown");
      }
      // fall through for objects/arrays
    }

    if (guessByValue && typeof v === "string") {
      const detections = collectStringDetections(
        v,
        { keyHint, depth },
        options,
      );
      const masked = applyDetectionsToString(v, detections, placeholder);
      if (masked !== v) return masked;
    }

    if (Array.isArray(v)) {
      return v.map((item) => walk(item, depth + 1));
    }

    if (isPlainObject(v)) {
      if (seen.has(v)) return seen.get(v);
      const out: Record<string, unknown> = {};
      seen.set(v, out);
      for (const [k, val] of Object.entries(v)) {
        out[k] = walk(val, depth + 1, k);
      }
      return out;
    }

    if (isClassified(v)) {
      // Should be handled by classificationOf, but keep this for extra safety.
      return placeholder(v.kind);
    }

    // Leave primitives + non-plain objects alone.
    return v;
  };

  return walk(value, 0) as T;
}

/**
 * Finds sensitive spans inside a string without changing it.
 *
 * @param value The text to inspect.
 * @param options Which detectors to run and the minimum confidence.
 * @returns The detections, each with a start/end range, kind and confidence.
 */
export function detectText(
  value: string,
  options?: Pick<
    RedactOptions,
    "useDefaultValueDetector" | "stringDetectors" | "minDetectionConfidence"
  >,
): StringDetection[] {
  return collectStringDetections(value, { depth: 0 }, options);
}

/**
 * Replaces sensitive spans inside a string with placeholders.
 *
 * @param value The text to redact.
 * @param options Which detectors to run and how to format placeholders.
 * @returns The redacted text.
 */
export function redactText(
  value: string,
  options?: Pick<
    RedactOptions,
    | "guessByValue"
    | "useDefaultValueDetector"
    | "stringDetectors"
    | "minDetectionConfidence"
    | "placeholder"
  >,
): string {
  const guessByValue = options?.guessByValue ?? true;
  if (!guessByValue) return value;

  const placeholder = options?.placeholder ?? defaultPlaceholder;
  const detections = detectText(value, options);
  return applyDetectionsToString(value, detections, placeholder);
}

/**
 * `JSON.stringify` that redacts the value first, so secrets never reach the output.
 *
 * @param value Any value.
 * @param options Redaction settings.
 * @param space Indentation passed to `JSON.stringify`.
 * @returns The JSON string of the redacted value.
 */
export function safeJsonStringify(
  value: unknown,
  options?: RedactOptions,
  space?: number,
): string {
  return JSON.stringify(redact(value, options), null, space);
}

/**
 * Convenience logger that will redact classified data and suspicious keys.
 * You can pass your own logger implementation (pino, winston, console, etc).
 */
export function safeLoggerAdapter(
  logger: Pick<Console, "info" | "warn" | "error" | "debug" | "log">,
): {
  info: (...args: unknown[]) => void;
  warn: (...args: unknown[]) => void;
  error: (...args: unknown[]) => void;
  debug: (...args: unknown[]) => void;
  log: (...args: unknown[]) => void;
} {
  return {
    info: (...args: unknown[]): void =>
      logger.info(...args.map((a) => redact(a))),
    warn: (...args: unknown[]): void =>
      logger.warn(...args.map((a) => redact(a))),
    error: (...args: unknown[]): void =>
      logger.error(...args.map((a) => redact(a))),
    debug: (...args: unknown[]): void =>
      logger.debug(...args.map((a) => redact(a))),
    log: (...args: unknown[]): void =>
      logger.log(...args.map((a) => redact(a))),
  };
}

/**
 * Helper for cases where you must emit a raw header value.
 * Prefer using the policy layer to validate crossings before revealing.
 */
export function httpAuthorizationBearer(
  tokenValue: import("./classification").TokenString,
): string {
  return `Bearer ${reveal(tokenValue)}`;
}
