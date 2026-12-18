/**
 * typesecure: classification-first security for TypeScript.
 *
 * Label data as `public`, `pii`, `secret`, `token` or `credential`, enforce
 * policies where data crosses a boundary (log, network, storage, analytics),
 * redact automatically and scan for leaks.
 *
 * This entry point is portable: it uses no Node built-ins and runs on Node.js,
 * Deno, Bun, Cloudflare Workers and in browsers. File scanning
 * (`scanFile`, `scanDirectory`) lives in `typesecure/node`.
 *
 * ```ts
 * import { secretText, defaultPolicy, assertAllowed, redact } from "typesecure";
 *
 * const password = secretText("s3cr3t-password");
 * console.log(redact({ password })); // password is masked
 * assertAllowed(defaultPolicy(), "log", { password }); // throws
 * ```
 *
 * @module
 */

export * from "./classification";
export * from "./redaction";
export * from "./policy";
export * from "./scanner";
export * from "./observability";
