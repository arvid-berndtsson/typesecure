/**
 * Node.js entry point: everything from the main entry point plus the
 * file-system scanners {@linkcode scanFile} and {@linkcode scanDirectory}.
 *
 * Import from `typesecure/node` only in runtimes that provide `node:fs`
 * (Node.js, Deno, Bun). The main entry point is portable and also runs on
 * Cloudflare Workers and in browsers.
 *
 * @module
 */
import { promises as fs } from "node:fs";
import path from "node:path";
import type { DataClassification } from "./classification";
import {
  applyBaselineDiff,
  scanText,
  type ClassificationFinding,
  type ConfidenceBand,
  type FindingAction,
  type ScanDirectoryOptions,
  type ScanFileOptions,
  type ScanReport,
  type ScanSummary,
} from "./scanner";
import { DEFAULT_BLOCKED_KINDS } from "./scanner-shared";

export * from "./index";

/**
 * Scans one text file and optionally fixes it.
 *
 * Binary files are skipped. With `fixMode: "in-place"` the file is rewritten; with
 * `"sanitized-copy"` a redacted copy is written to `outputDir`.
 *
 * @param filePath Path of the file to scan.
 * @param options Scan and fix settings.
 * @returns The findings, whether the file was fixed and the redacted text.
 */
export async function scanFile(
  filePath: string,
  options?: ScanFileOptions,
): Promise<
  Readonly<{
    findings: ClassificationFinding[];
    fixed: boolean;
    redactedText?: string;
  }>
> {
  const encoding: "utf8" = options?.encoding ?? "utf8";
  const content = await fs.readFile(filePath, { encoding });

  if (content.includes("\u0000")) {
    return { findings: [], fixed: false };
  }

  const textResult = scanText(content, {
    ...options,
    filePath,
    path: filePath,
  });

  let fixed = false;
  const mode = options?.fixMode ?? "none";

  if (mode !== "none" && textResult.findings.length > 0) {
    const redacted = textResult.redactedText;
    if (mode === "in-place") {
      await fs.writeFile(filePath, redacted, { encoding });
      fixed = true;
    } else if (mode === "sanitized-copy") {
      const outputDir = options?.outputDir ?? "typesecure-sanitized";
      const baseName = path.basename(filePath);
      await fs.mkdir(outputDir, { recursive: true });
      await fs.writeFile(path.join(outputDir, baseName), redacted, {
        encoding,
      });
      fixed = true;
    }
  }

  return {
    findings: textResult.findings,
    fixed,
    redactedText: textResult.redactedText,
  };
}

async function collectFiles(
  root: string,
  options: Readonly<{
    includeExtensions: readonly string[];
    excludeDirs: readonly string[];
  }>,
): Promise<string[]> {
  const stat = await fs.stat(root);
  if (stat.isFile()) return [root];

  const out: string[] = [];
  const walk = async (dir: string): Promise<void> => {
    const entries = await fs.readdir(dir, { withFileTypes: true });
    for (const entry of entries) {
      const fullPath = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (options.excludeDirs.includes(entry.name)) continue;
        await walk(fullPath);
      } else if (entry.isFile()) {
        const ext = path.extname(entry.name).toLowerCase();
        if (
          options.includeExtensions.length > 0 &&
          !options.includeExtensions.includes(ext)
        ) {
          continue;
        }
        out.push(fullPath);
      }
    }
  };

  await walk(root);
  return out;
}

function emptySummary(): {
  totalFindings: number;
  byKind: Record<DataClassification | "unknown", number>;
  byConfidenceBand: Record<ConfidenceBand, number>;
  byAction: Record<FindingAction, number>;
} {
  return {
    totalFindings: 0,
    byKind: {
      public: 0,
      pii: 0,
      secret: 0,
      token: 0,
      credential: 0,
      unknown: 0,
    },
    byConfidenceBand: {
      low: 0,
      medium: 0,
      high: 0,
    },
    byAction: {
      info: 0,
      review: 0,
      block: 0,
    },
  };
}

function summarize(findings: readonly ClassificationFinding[]): ScanSummary {
  const summary = emptySummary();
  summary.totalFindings = findings.length;

  for (const finding of findings) {
    summary.byKind[finding.kind] += 1;
    summary.byConfidenceBand[finding.confidenceBand] += 1;
    summary.byAction[finding.recommendedAction] += 1;
  }

  return summary;
}


/**
 * Scans files and directories for sensitive data.
 *
 * This is what `typesecure scan` runs. Common build and VCS folders (such as
 * `node_modules` and `.git`) are skipped.
 *
 * @param inputPaths Files or directories to scan.
 * @param options Scan, fix and baseline settings.
 * @returns A {@linkcode ScanReport}.
 */
export async function scanDirectory(
  inputPaths: readonly string[],
  options?: ScanDirectoryOptions,
): Promise<ScanReport> {
  const includeExtensions = options?.includeExtensions ?? [
    ".log",
    ".txt",
    ".json",
    ".md",
    ".csv",
    ".env",
    ".yaml",
    ".yml",
    ".xml",
  ];
  const excludeDirs = options?.excludeDirs ?? [
    ".git",
    "node_modules",
    "dist",
    "coverage",
  ];

  const files = new Set<string>();
  for (const inputPath of inputPaths) {
    const resolved = path.resolve(inputPath);
    const items = await collectFiles(resolved, {
      includeExtensions,
      excludeDirs,
    });
    for (const file of items) files.add(file);
  }

  const sortedFiles = [...files].sort((a, b) => a.localeCompare(b));

  const allFindings: ClassificationFinding[] = [];
  const fixedFiles: string[] = [];

  for (const file of sortedFiles) {
    const { findings, fixed } = await scanFile(file, options);
    allFindings.push(...findings);
    if (fixed) fixedFiles.push(file);
    if (
      typeof options?.maxFindings === "number" &&
      options.maxFindings > 0 &&
      allFindings.length >= options.maxFindings
    ) {
      break;
    }
  }

  const baseline = options?.baseline;
  const findingsWithBaseline = baseline
    ? applyBaselineDiff(allFindings, baseline, options?.newOnly ?? false)
    : allFindings;

  const blockedKinds = options?.failOnKinds ?? DEFAULT_BLOCKED_KINDS;
  const blockingFindings = findingsWithBaseline.filter(
    (f) =>
      blockedKinds.includes(f.kind as DataClassification) &&
      (f.recommendedAction === "block" || f.confidenceBand === "high"),
  );

  const newFindings = findingsWithBaseline.filter((f) => f.isNew === true);

  return {
    scannedPaths: inputPaths.map((p) => path.resolve(p)),
    scannedFiles: sortedFiles.length,
    findings: findingsWithBaseline,
    newFindings,
    blockingFindings,
    fixedFiles,
    summary: summarize(findingsWithBaseline),
  };
}
