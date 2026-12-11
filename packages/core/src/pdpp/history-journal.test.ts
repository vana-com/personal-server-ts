import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { defaultPendingJournalIo } from "./history-node.js";
import { PendingActionJournal, type PendingOwnerAction } from "./history.js";

const action = (
  id: string,
  kind: PendingOwnerAction["kind"],
): PendingOwnerAction => ({
  action_id: id,
  subject_id: "fixture",
  recorded_at: "2026-12-11T00:00:00.000Z",
  kind,
  action: id,
  grant_ids: ["fixture_grant"],
  dispositions: {},
});

describe("pending owner action durability", () => {
  it("uses one append, not a read-and-replace, and retains prior and subsequent entries", () => {
    const dir = mkdtempSync(join(tmpdir(), "pdpp-pending-journal-"));
    try {
      const path = join(dir, "pending.jsonl");
      const append = vi.fn(defaultPendingJournalIo.appendDurably);
      const read = vi.fn(defaultPendingJournalIo.read);
      const replace = vi.fn(defaultPendingJournalIo.writeDurably);
      const journal = new PendingActionJournal(path, {
        read,
        appendDurably: append,
        writeDurably: replace,
      });
      const prior = action("prior", "end");
      const batch = [
        action("one", "first_return"),
        action("two", "first_return"),
      ];
      const later = action("later", "erasure");
      journal.append(prior);
      const original = readFileSync(path, "utf8");
      append.mockClear();

      journal.appendBatch(batch);

      expect(append).toHaveBeenCalledTimes(1);
      expect(read).not.toHaveBeenCalled();
      expect(replace).not.toHaveBeenCalled();
      expect(readFileSync(path, "utf8").startsWith(original)).toBe(true);

      new PendingActionJournal(path, defaultPendingJournalIo).append(later);
      expect(journal.list()).toEqual([prior, ...batch, later]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  const firstReturns = [
    action("one", "first_return"),
    action("two", "first_return"),
  ];
  function writtenBatch() {
    let bytes = "";
    const writer = new PendingActionJournal("fixture", {
      read: () => null,
      appendDurably: (_path, text) => {
        bytes = text;
      },
      writeDurably: () => undefined,
    });
    writer.appendBatch(firstReturns);
    return bytes;
  }
  function readFixture(raw: string) {
    return new PendingActionJournal("fixture", {
      read: () => raw,
      appendDurably: () => undefined,
      writeDurably: () => undefined,
    }).list();
  }

  it("ignores a batch missing only the last newline", () => {
    expect(readFixture(writtenBatch().slice(0, -1))).toEqual([]);
    expect(readFixture(writtenBatch())).toEqual(firstReturns);
  });

  it("ignores a batch missing a member but keeps later complete actions", () => {
    const [first] = writtenBatch().split("\n");
    const later = action("later", "erasure");
    expect(readFixture(`${first}\n${JSON.stringify(later)}\n`)).toEqual([
      later,
    ]);
  });

  it("does not turn an earlier unterminated tail into a complete batch on the next append", () => {
    const dir = mkdtempSync(join(tmpdir(), "pdpp-pending-tail-"));
    try {
      const path = join(dir, "pending.jsonl");
      const prior = action("prior", "end");
      const later = action("later", "erasure");
      writeFileSync(
        path,
        `${JSON.stringify(prior)}\n${writtenBatch().slice(0, -1)}`,
      );
      const journal = new PendingActionJournal(path, defaultPendingJournalIo);
      expect(journal.list()).toEqual([prior]);
      journal.append(later);
      expect(journal.list()).toEqual([prior, later]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("uses action lines readable by the pre-batch parser", () => {
    // The pre-change list read each nonempty line as one action, ignoring bad JSON.
    const oldRead = (raw: string) =>
      raw
        .split("\n")
        .filter((line) => line.trim().length > 0)
        .flatMap((line) => {
          try {
            return [JSON.parse(line) as PendingOwnerAction];
          } catch {
            return [];
          }
        });
    const legacy = oldRead(writtenBatch());
    expect(legacy).toHaveLength(firstReturns.length);
    expect(
      legacy.map(({ action_id, kind, grant_ids }) => ({
        action_id,
        kind,
        grant_ids,
      })),
    ).toEqual(
      firstReturns.map(({ action_id, kind, grant_ids }) => ({
        action_id,
        kind,
        grant_ids,
      })),
    );
  });
});
