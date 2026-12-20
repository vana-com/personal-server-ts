import { DynamoDBClient } from "@aws-sdk/client-dynamodb";
import { expect, it, vi } from "vitest";
import { createFakeFrontKeeper, createFakeHost } from "../testing/fake-host.js";
import {
  ConditionFailed,
  createMemoryStateTable,
  SignInUnavailableError,
} from "../state/index.js";
import { initializeFrontEra } from "./initialize-era.js";
import { origin, settings } from "./oauth.test-utils.js";
import { createReport } from "./report.js";
import { createFrontDoor } from "./service.js";

it("only the guest initializer can create the missing era and it cannot replace it", async () => {
  const host = createFakeHost();
  const metrics = vi.spyOn(host, "metrics");
  const keeper = createFakeFrontKeeper({ host });
  const table = createMemoryStateTable();
  const close = vi.fn();
  const ports = {
    host,
    keeper,
    report: createReport(() => {}),
    openDynamo: () => ({ table, buckets: table, close }),
  };
  const config = {
    ...settings,
    minimumEra: 7,
    dynamo: { region: "us-east-1", tableName: "sign-ins", current: "test" },
  };
  const era = { pk: "era", sk: "era" };
  await expect(createFrontDoor(config, ports)).rejects.toThrow(
    SignInUnavailableError,
  );
  expect(await table.get(era)).toBeNull();

  await initializeFrontEra(config, ports);
  expect(metrics).toHaveBeenCalledWith({ era_initialized: 1 });
  const first = await table.get(era);
  expect(first).toMatchObject({ rev: 1, body: expect.any(Uint8Array) });
  await expect(
    initializeFrontEra({ ...config, minimumEra: 8 }, ports),
  ).rejects.toThrow(ConditionFailed);
  expect(metrics).toHaveBeenLastCalledWith({ era_exists: 1 });
  expect(await table.get(era)).toEqual(first);
  expect(close).toHaveBeenCalledTimes(3);

  const service = await createFrontDoor(config, ports);
  try {
    expect((await service.fetch(new Request(origin + "/healthz"))).status).toBe(
      200,
    );
  } finally {
    await service.drain(0);
  }
});

it("requires sealed DynamoDB settings before contacting the keeper", async () => {
  const host = createFakeHost();
  const keeper = createFakeFrontKeeper({ host });
  const status = vi.spyOn(keeper, "status");
  await expect(initializeFrontEra(settings, { keeper, host })).rejects.toThrow(
    "requires DynamoDB",
  );
  expect(status).not.toHaveBeenCalled();
});

it("sends a single conditional put to the measured table without reading first", async () => {
  const host = createFakeHost();
  const keeper = createFakeFrontKeeper({ host });
  const send = vi.spyOn(DynamoDBClient.prototype, "send").mockResolvedValue({});
  try {
    await initializeFrontEra(
      {
        minimumEra: 1,
        dynamo: { region: "us-east-1", tableName: "state", current: "test" },
      },
      { host, keeper },
    );
    expect(send.mock.calls.map(([command]) => command.input)).toMatchObject([
      {
        TransactItems: [
          {
            Put: {
              TableName: "state",
              ConditionExpression: "attribute_not_exists(pk)",
              Item: {
                pk: { S: "era" },
                sk: { S: "era" },
                rev: { N: "1" },
                body: { B: expect.any(Uint8Array) },
              },
            },
          },
        ],
      },
    ]);
  } finally {
    send.mockRestore();
  }
});
