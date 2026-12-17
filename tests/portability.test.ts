/**
 * @jest-environment node
 */
import { promises as fs } from "node:fs";
import path from "node:path";

// The main entry point must stay free of Node-only modules so it can run on
// Cloudflare Workers and in browsers. Only src/node.ts and src/cli.ts may use them.
const NODE_ONLY_FILES = new Set(["node.ts", "cli.ts"]);

async function sourceFiles(dir: string): Promise<string[]> {
  const out: string[] = [];
  for (const entry of await fs.readdir(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...(await sourceFiles(full)));
    else if (entry.name.endsWith(".ts") && !entry.name.endsWith(".d.ts")) {
      out.push(full);
    }
  }
  return out;
}

describe("portable entry point", () => {
  it("does not import node: modules outside node.ts and cli.ts", async () => {
    const srcDir = path.resolve("src");
    const offenders: string[] = [];
    for (const file of await sourceFiles(srcDir)) {
      if (NODE_ONLY_FILES.has(path.basename(file))) continue;
      const text = await fs.readFile(file, "utf8");
      if (
        /\bfrom\s+["']node:|\bimport\(\s*["']node:|require\(\s*["']node:/.test(
          text,
        )
      ) {
        offenders.push(path.relative(srcDir, file));
      }
    }
    expect(offenders).toEqual([]);
  });
});
