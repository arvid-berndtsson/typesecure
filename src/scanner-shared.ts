import type { DataClassification } from "./classification";

/** Kinds that make a finding blocking unless overridden. Internal. */
export const DEFAULT_BLOCKED_KINDS: readonly DataClassification[] = [
  "secret",
  "token",
  "credential",
];
