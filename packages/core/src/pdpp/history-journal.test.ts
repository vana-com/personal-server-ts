import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { defaultPendingJournalIo } from "./history-node.js";
import { PendingActionJournal, type PendingOwnerAction } from "./history.js";

const action = (id: string, kind: PendingOwnerAction["kind"]): PendingOwnerAction => ({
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
      const journal = new PendingActionJournal(path, { read, appendDurably: append, writeDurably: replace });
      const prior = action("prior", "end");
      const batch = [action("one", "first_return"), action("two", "first_return")];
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

  it("does not replay a partially present batch frame as individual receipts", () => {
    const retained = action("retained", "end");
    const later = action("later", "erasure");
    const prefix = JSON.stringify({ first_returns_v1: [action("one", "first_return"), action("two", "first_return")] });
    const journal = new PendingActionJournal("fixture", {
      read: () => [JSON.stringify(retained), prefix.slice(0, -20), JSON.stringify(later)].join("\n"),
      appendDurably: () => undefined,
      writeDurably: () => undefined,
    });
    expect(journal.list()).toEqual([retained, later]);
  });
});
