import {
  DynamoDBClient,
  TransactionCanceledException,
  TransactionConflictException,
  UpdateItemCommand,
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
