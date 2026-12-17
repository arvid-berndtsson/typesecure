import { z } from "zod";

/**
 * The sensitivity label attached to a piece of data.
 *
 * - `public`: safe to log, send or store anywhere
 * - `pii`: personal data (names, emails, phone numbers, ...)
 * - `secret`: private values such as passwords
 * - `token`: bearer/session/API tokens
 * - `credential`: credentials such as keys and connection strings
 */
export type DataClassification =
  | "public"
  | "pii"
  | "secret"
  | "token"
  | "credential";

// Public aliases for consumers who prefer shorter naming.
/** Short alias for {@linkcode DataClassification}. */
export type Kind = DataClassification;
/** Alias for {@linkcode DataClassification}. */
export type Classification = DataClassification;

const TYPESECURE_SYMBOL: unique symbol = Symbol.for(
  "typesecure.classified",
) as unknown as typeof TYPESECURE_SYMBOL;

/**
 * A value tagged with its {@linkcode DataClassification}.
 *
 * Classified values are opaque on purpose: they redact themselves in logs and
 * serialization and can only be read with {@linkcode reveal}.
 *
 * @typeParam K The classification kind.
 * @typeParam T The wrapped value type.
 */
export type Classified<K extends DataClassification, T> = Readonly<{
  kind: K;
  value: T;
  [TYPESECURE_SYMBOL]: true;
}>;

/** A string classified as `public`. */
export type PublicString = Classified<"public", string>;
/** A string classified as `pii` (personally identifiable information). */
export type PIIString = Classified<"pii", string>;
/** A string classified as `secret`. */
export type SecretString = Classified<"secret", string>;
/** A string classified as `token`. */
export type TokenString = Classified<"token", string>;
/** A string classified as `credential`. */
export type CredentialString = Classified<"credential", string>;

function makeClassified<K extends DataClassification, T>(
  kind: K,
  value: T,
): Classified<K, T> {
  return { kind, value, [TYPESECURE_SYMBOL]: true } as const;
}

/**
 * Type guard that checks whether a value was created by one of the classification constructors
 * (such as {@linkcode secretText}).
 *
 * @param value The value to check.
 * @returns `true` if the value is a classified wrapper.
 */
export function isClassified(
  value: unknown,
): value is Classified<DataClassification, unknown> {
  return (
    typeof value === "object" &&
    value !== null &&
    (value as Record<string | symbol, unknown>)[TYPESECURE_SYMBOL] === true &&
    typeof (value as { kind?: unknown }).kind === "string" &&
    "value" in (value as Record<string, unknown>)
  );
}

/**
 * Returns the {@linkcode DataClassification} of a classified value.
 *
 * @param value Any value.
 * @returns The classification kind, or `undefined` if the value is not classified.
 */
export function classificationOf(
  value: unknown,
): DataClassification | undefined {
  return isClassified(value) ? value.kind : undefined;
}

/**
 * Intentionally explicit: use this when you need the raw string (e.g. building an HTTP header).
 * Prefer passing classified values to safe sinks/policies instead of revealing early.
 */
export function reveal<T>(value: Classified<DataClassification, T>): T {
  return value.value;
}

// ---- Constructors (Zod-backed) ----

const NonEmptyString: z.ZodString = z.string().min(1);

/** Zod schema that parses a non-empty string into a {@linkcode PublicString}. */
export const PublicStringSchema: z.ZodType<PublicString, string> =
  NonEmptyString.transform((v): PublicString => makeClassified("public", v));
/** Zod schema that parses a non-empty string into a {@linkcode PIIString}. */
export const PIIStringSchema: z.ZodType<PIIString, string> =
  NonEmptyString.transform((v): PIIString => makeClassified("pii", v));
/** Zod schema that parses a non-empty string into a {@linkcode SecretString}. */
export const SecretStringSchema: z.ZodType<SecretString, string> =
  NonEmptyString.transform((v): SecretString => makeClassified("secret", v));
/** Zod schema that parses a non-empty string into a {@linkcode TokenString}. */
export const TokenStringSchema: z.ZodType<TokenString, string> =
  NonEmptyString.transform((v): TokenString => makeClassified("token", v));
/** Zod schema that parses a non-empty string into a {@linkcode CredentialString}. */
export const CredentialStringSchema: z.ZodType<CredentialString, string> = NonEmptyString.transform(
  (v): CredentialString => makeClassified("credential", v),
);

/**
 * Classifies a string as `public`.
 *
 * @param value A non-empty string.
 * @returns A {@linkcode PublicString}.
 * @throws If the string is empty.
 */
export function publicText(value: string): PublicString {
  return PublicStringSchema.parse(value);
}
/**
 * Classifies a string as `pii`.
 *
 * @param value A non-empty string.
 * @returns A {@linkcode PIIString}.
 * @throws If the string is empty.
 */
export function piiText(value: string): PIIString {
  return PIIStringSchema.parse(value);
}
/**
 * Classifies a string as `secret`.
 *
 * ```ts
 * const dbPassword = secretText("s3cr3t-password");
 * ```
 *
 * @param value A non-empty string.
 * @returns A {@linkcode SecretString}.
 * @throws If the string is empty.
 */
export function secretText(value: string): SecretString {
  return SecretStringSchema.parse(value);
}
/**
 * Classifies a string as `token`.
 *
 * @param value A non-empty string.
 * @returns A {@linkcode TokenString}.
 * @throws If the string is empty.
 */
export function token(value: string): TokenString {
  return TokenStringSchema.parse(value);
}
/**
 * Classifies a string as `credential`.
 *
 * @param value A non-empty string.
 * @returns A {@linkcode CredentialString}.
 * @throws If the string is empty.
 */
export function credential(value: string): CredentialString {
  return CredentialStringSchema.parse(value);
}
