import { describe, expect, it, vi } from "vitest";
import { handleOwnerConnectorDelete } from "./owner-connector-delete.js";

describe("owner connector delete after durable acceptance", () => {
  it("acknowledges the accepted delete even if the status read fails", async () => {
    const requestConnectionDelete = vi.fn(async (_connector: string) => ({
      deleteId: "delete-1",
      fenced: false,
    }));
    const deleteStatusSnapshot = vi.fn(async (_connector: string) => {
      throw new Error("local status unavailable");
    });

    const response = await handleOwnerConnectorDelete(
      new Request("https://ps.example/v1/owner/connectors/oura", {
        method: "DELETE",
      }),
      "oura",
      {
        authorizeOwner: async () => undefined,
        mode: { read: () => "switched" },
        connectionDelete: { requestConnectionDelete, deleteStatusSnapshot },
      },
    );

    expect(requestConnectionDelete.mock.calls).toEqual([["oura"]]);
    expect(deleteStatusSnapshot.mock.calls).toEqual([["oura"]]);
    expect(response.status).toBe(202);
    expect(response.headers.get("cache-control")).toBe("no-store");
    expect(await response.json()).toEqual({
      deleteId: "delete-1",
      fenced: false,
    });
  });
});
