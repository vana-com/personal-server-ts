import Database from "better-sqlite3";
import { expect, it, vi } from "vitest";
import { sourceDeleteJournal } from "./source-delete-journal.js";

it("does not replay a completed intent from a stale recovery listing", async () => {
  const db = new Database(":memory:");
  try {
    const journal = sourceDeleteJournal(db);
    const intent = journal.prepare(() => ({
      id: "delete-1",
      connector: "oura",
      sourceIds: ["https://registry.pdpp.dev/sources/oura"],
      scopes: ["oura.activity"],
      candidates: ["oura"],
      instances: ["oura:owner"],
    }))!;
    const [listed] = journal.pending();
    journal.complete(intent, () => {});
    const deleteNewData = vi.fn(async () => "the old plan ran");

    await expect(journal.run(listed!, deleteNewData)).resolves.toBeNull();
    expect(deleteNewData).not.toHaveBeenCalled();
  } finally {
    db.close();
  }
});
