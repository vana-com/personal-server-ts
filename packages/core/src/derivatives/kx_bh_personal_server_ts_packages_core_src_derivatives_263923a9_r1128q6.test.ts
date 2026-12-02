import { describe, expect, it } from "vitest";
import { buildQuestionMessages, trimSourceData } from "./prompt.js";

describe("question source excerpt", () => {
  it("fits the source budget after the prompt encodes the excerpt", () => {
    const maxChars = 80;
    const trimmed = trimSourceData(
      { notes: ['Quote " then backslash \\ and a newline\n 😀 '.repeat(20)] },
      { maxChars },
    );

    expect(trimmed).toMatchObject({ truncated: true, kept: 1, total: 1 });
    expect(trimmed.data).toMatch(/\.\.\.\[truncated\]$/);
    const [, user] = buildQuestionMessages({
      question: "What did my note say?",
      sources: [
        { ...trimmed, scope: "notes", collectedAt: "2026-12-01", version: 1 },
      ],
    });
    const dataLine = user!.content
      .split("\n")
      .find((line) => line.startsWith('"'));
    expect(dataLine).toBeDefined();
    expect(dataLine!.length).toBeLessThanOrEqual(maxChars);
  });
});
