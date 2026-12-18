import {
  DynamoDBClient,
  TransactionCanceledException,
} from "@aws-sdk/client-dynamodb";
import { expect, it, vi } from "vitest";
import { createDynamoStateTable } from "./dynamo.js";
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
