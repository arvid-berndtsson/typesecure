import {
  classificationOf,
  isClassified,
  type DataClassification,
} from "./classification";
import { redact, type RedactOptions } from "./redaction";

/** A boundary that data can cross: `log`, `network`, `storage` or `analytics`. */
export type PolicyAction = "log" | "network" | "storage" | "analytics";

/**
 * The result of checking data against a {@linkcode Policy}.
 *
 * When `allowed` is `false`, `reason` explains why and `detectedKinds` lists
 * the classifications that were found.
 */
export type PolicyDecision = Readonly<{
  allowed: boolean;
  reason?: string;
  detectedKinds?: DataClassification[];
}>;

/**
 * Rules that say which {@linkcode DataClassification} kinds may cross which {@linkcode PolicyAction}.
 *
 * Use {@linkcode defaultPolicy} for a safe starting point.
 */
export type Policy = Readonly<{
  name: string;
  allow: Record<PolicyAction, ReadonlySet<DataClassification>>;
  redactBefore?: ReadonlySet<PolicyAction>;
  redaction?: RedactOptions;
}>;

function detectedKindsDeep(
  value: unknown,
  maxDepth: number = 25,
): DataClassification[] {
  const kinds = new Set<DataClassification>();
  const seen = new WeakSet<object>();

  const walk = (v: unknown, depth: number): void => {
    if (depth > maxDepth) return;
    const kind = classificationOf(v);
    if (kind) kinds.add(kind);

    if (Array.isArray(v)) {
      for (const item of v) walk(item, depth + 1);
      return;
    }

    if (typeof v === "object" && v !== null) {
      if (seen.has(v)) return;
      seen.add(v);
      if (isClassified(v)) return; // already recorded kind above
      for (const val of Object.values(v as Record<string, unknown>)) {
        walk(val, depth + 1);
      }
    }
  };

  walk(value, 0);
  return [...kinds];
}

/**
 * Creates the default policy.
 *
 * - `log` and `analytics`: public data only (and values are redacted first)
 * - `network`: public data and tokens
 * - `storage`: every kind
 *
 * @returns The default {@linkcode Policy}.
 */
export function defaultPolicy(): Policy {
  const allow = {
    log: new Set<DataClassification>(["public"]),
    analytics: new Set<DataClassification>(["public"]),
    network: new Set<DataClassification>(["public", "token"]),
    storage: new Set<DataClassification>([
      "public",
      "pii",
      "secret",
      "token",
      "credential",
    ]),
  } as const;

  return {
    name: "typesecure.default",
    allow,
    redactBefore: new Set<PolicyAction>(["log", "analytics"]),
    redaction: { guessByKey: true },
  };
}

/**
 * Checks data against a policy without throwing.
 *
 * @param policy The policy to apply.
 * @param action The boundary the data is about to cross.
 * @param data Any value; classified values are found at any depth.
 * @returns A {@linkcode PolicyDecision}.
 */
export function decide(
  policy: Policy,
  action: PolicyAction,
  data: unknown,
): PolicyDecision {
  const detected = detectedKindsDeep(data);
  const allowedKinds = policy.allow[action];

  const disallowed = detected.filter((k) => !allowedKinds.has(k));
  if (disallowed.length > 0) {
    return {
      allowed: false,
      reason: `Policy '${policy.name}' disallows kinds [${disallowed.join(", ")}] for action '${action}'.`,
      detectedKinds: detected,
    };
  }

  return { allowed: true, detectedKinds: detected };
}

/**
 * Throws if the policy does not allow the data to cross the boundary.
 *
 * ```ts
 * assertAllowed(defaultPolicy(), "log", { password: secretText("x") }); // throws
 * ```
 *
 * @param policy The policy to apply.
 * @param action The boundary the data is about to cross.
 * @param data Any value.
 * @throws If the decision is not allowed.
 */
export function assertAllowed(
  policy: Policy,
  action: PolicyAction,
  data: unknown,
): void {
  const d = decide(policy, action, data);
  if (!d.allowed) {
    throw new Error(d.reason ?? "Policy denied action.");
  }
}

/** A record of one policy decision, as returned by {@linkcode audit}. */
export type AuditEvent = Readonly<{
  at: number;
  policy: string;
  action: PolicyAction;
  decision: PolicyDecision;
}>;

/**
 * Evaluates a policy decision and returns it as a timestamped {@linkcode AuditEvent}.
 *
 * @param policy The policy to apply.
 * @param action The boundary the data is about to cross.
 * @param data Any value.
 * @returns The audit event; it never throws.
 */
export function audit(
  policy: Policy,
  action: PolicyAction,
  data: unknown,
): AuditEvent {
  return {
    at: Date.now(),
    policy: policy.name,
    action,
    decision: decide(policy, action, data),
  };
}

/**
 * Safe sink example: log with enforcement + redaction (if configured).
 */
export function policyLog(
  policy: Policy,
  logger: Pick<Console, "info" | "warn" | "error" | "debug" | "log">,
  level: keyof Pick<Console, "info" | "warn" | "error" | "debug" | "log">,
  ...args: unknown[]
): void {
  assertAllowed(policy, "log", args);
  const shouldRedact = policy.redactBefore?.has("log") ?? false;
  const out = shouldRedact
    ? args.map((a) => redact(a, policy.redaction))
    : args;
  logger[level](...out);
}
