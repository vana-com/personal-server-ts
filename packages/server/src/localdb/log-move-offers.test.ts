import { afterEach, expect, it, vi } from "vitest";
import { closeWorldDrivers, CONTROL } from "./log-world.test-utils.js";
import { cutoverFixture } from "./replication-cutover-fixture.test-utils.js";

afterEach(closeWorldDrivers);

it("moves a source later in the same session when the first offer found the Gateway down", async () => {
  const fx = await cutoverFixture();
  const offered: string[] = [];
  const app = await fx.w.device("app", {
    cutover: {
      ...fx.writer.deps.cutover!,
      async activateConnection({ connectionId, seedReplicationLifetime }) {
        const result = await seedReplicationLifetime({ connectionId });
        offered.push(result.kind);
      },
    },
  });
  await app.run("seed", [{ stream: "s0", id: "one" }]);
  const moves = () => app.db.query("SELECT legacy_id FROM log_cutovers");

  fx.outage.down = true;
  await app.cycle();
  await vi.waitFor(() => expect(offered).toEqual(["retry"]));
  expect(await moves()).toEqual([]);

  fx.outage.down = false;
  await app.cycle();
  expect(offered).toEqual(["retry"]);

  fx.w.setClock(1000 + 2 * 60_000);
  await app.cycle();
  await vi.waitFor(() => expect(offered).toEqual(["retry", "activated"]));
  expect(await moves()).toEqual([{ legacy_id: CONTROL }]);
  expect(
    await app.db.query(
      "SELECT COUNT(*) AS n FROM records JOIN log_cutovers ON lifetime=connection_id",
    ),
  ).toEqual([{ n: 1 }]);
});
