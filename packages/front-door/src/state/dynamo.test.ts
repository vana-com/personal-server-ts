import {
  ConditionalCheckFailedException,
  DynamoDBClient,
  TransactionConflictException,
  UpdateItemCommand,
  TransactionCanceledException,
} from "@aws-sdk/client-dynamodb";
import { createStoredPositions } from "./positions.js";
import { CODEC, KEYS } from "./sign-in.test-utils.js";
import { expect, it, vi } from "vitest";
import { createDynamoStateTable, openDynamo } from "./dynamo.js";
import { ConditionFailed } from "./state-table.js";

it("retries a conflict with the same transaction token, then reports the condition index", async () => {
  const client = new DynamoDBClient({ region: "local", maxAttempts: 1 });
  const cancelled = (Code: string) =>
    new TransactionCanceledException({
      $metadata: {},
      message: "cancelled",
      CancellationReasons: [{ Code: "None" }, { Code }],
    });
  const send = vi
    .spyOn(client, "send")
    .mockRejectedValueOnce(cancelled("TransactionConflict"))
    .mockRejectedValueOnce(cancelled("ConditionalCheckFailed"));
  const table = createDynamoStateTable(client, "test");
  await expect(
    table.write(
      ["a", "b"].map((sk) => ({ op: "check", key: { pk: "P", sk }, rev: 1 })),
    ),
  ).rejects.toEqual(new ConditionFailed(1));
  const tokens = send.mock.calls.map(([call]) => call.input.ClientRequestToken);
  expect(tokens).toEqual([expect.any(String), tokens[0]]);
});

it("pages bounded owner queries and stops after the lookahead link", async () => {
  const client = new DynamoDBClient({ region: "local" });
  const key = { pk: { S: "P" }, sk: { S: "C#123" } };
  const row = { ...key, rev: { N: "1" }, body: { B: new Uint8Array([1]) } };
  const send = vi
    .spyOn(client, "send")
    .mockResolvedValueOnce({
      Items: Array(32).fill(row),
      LastEvaluatedKey: key,
    })
    .mockResolvedValueOnce({ Items: [row], LastEvaluatedKey: key });
  const table = createDynamoStateTable(client, "test");
  expect(await table.query("P", "C#", 33)).toHaveLength(33);
  expect(send.mock.calls.map(([command]) => command.input)).toMatchObject([
    { Limit: 32, ScanIndexForward: false },
    { Limit: 1, ExclusiveStartKey: key },
  ]);
});
it("retries a position update racing first insertion with the same signal", async () => {
  const client = new DynamoDBClient({ region: "local", maxAttempts: 1 });
  const send = vi
    .spyOn(client, "send")
    .mockRejectedValueOnce(
      new TransactionConflictException({ $metadata: {}, message: "inserting" }),
    )
    .mockResolvedValueOnce({});
  const table = createDynamoStateTable(client, "test");
  const signal = new AbortController().signal;
  await table.advance(
    { pk: "owner", sk: "source", rev: 1, body: new Uint8Array([1]), rank: "2" },
    signal,
  );
  expect(send).toHaveBeenCalledTimes(2);
  for (const [command, options] of send.mock.calls) {
    expect(command).toBeInstanceOf(UpdateItemCommand);
    expect(options).toEqual({ abortSignal: signal });
  }
  client.destroy();
});

it("passes the same cancellation signal to every store call on first insert", async () => {
  const client = new DynamoDBClient({ region: "local" });
  const send = vi
    .spyOn(client, "send")
    .mockRejectedValueOnce(
      new ConditionalCheckFailedException({ $metadata: {}, message: "absent" }),
    )
    .mockResolvedValueOnce({})
    .mockResolvedValueOnce({});
  const store = createStoredPositions(
    createDynamoStateTable(client, "test"),
    CODEC,
    KEYS.lookup,
  );
  const cancel = new AbortController();
  await store.save(
    "id:1",
    { connector: "chat", namespace: "", controlVersion: 1, logPosition: 0 },
    cancel.signal,
  );
  expect(send.mock.calls.map(([command]) => command.constructor.name)).toEqual([
    "UpdateItemCommand",
    "GetItemCommand",
    "TransactWriteItemsCommand",
  ]);
  cancel.abort();
  for (const [, options] of send.mock.calls)
    expect(options).toEqual({ abortSignal: cancel.signal });
  client.destroy();
});

it("refuses to open without keeper credentials even with AWS env credentials", () => {
  vi.stubEnv("AWS_ACCESS_KEY_ID", "ambient");
  vi.stubEnv("AWS_SECRET_ACCESS_KEY", "ambient");
  try {
    expect(() => openDynamo("us-east-1", "state", undefined!)).toThrow(
      /credentials/,
    );
  } finally {
    vi.unstubAllEnvs();
  }
});
