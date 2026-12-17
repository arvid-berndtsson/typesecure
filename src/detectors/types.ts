import type { DataClassification } from "../classification";

/**
 * A sensitive span found inside a string.
 *
 * `start` and `end` are character offsets, `kind` is the detected classification
 * and `confidence` is a number between 0 and 1.
 */
export type StringDetection = Readonly<{
  start: number;
  end: number;
  kind: DataClassification | "unknown";
  confidence?: number;
  source?: string;
}>;

/**
 * A function that finds sensitive spans in a string.
 *
 * Use it to plug in custom detectors (patterns, NER, ML models).
 */
export type StringDetector = (
  value: string,
  context: Readonly<{
    keyHint?: string;
    depth: number;
  }>,
) => readonly StringDetection[];
