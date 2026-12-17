import { createHash } from "node:crypto";
import { sha256Hex } from "../src/sha256";

describe("sha256Hex", () => {
  const samples = [
    "",
    "abc",
    "secret|token|$.a.b||-1|-1|",
    "héllo wörld ✓ 日本語 😀",
    "a".repeat(55),
    "a".repeat(56),
    "a".repeat(63),
    "a".repeat(64),
    "a".repeat(65),
    "x".repeat(10_000),
  ];

  it.each(samples.map((s) => [s.length, s] as const))(
    "matches node:crypto for input of length %i",
    (_len, input) => {
      expect(sha256Hex(input)).toBe(
        createHash("sha256").update(input).digest("hex"),
      );
    },
  );
});
