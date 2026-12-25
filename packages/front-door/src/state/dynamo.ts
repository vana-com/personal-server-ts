import { checkDynamoSettings } from "./settings.js";
import { randomUUID } from "node:crypto";
import { setTimeout as sleep } from "node:timers/promises";
import {
  ConditionalCheckFailedException,
  DynamoDBClient,
  GetItemCommand,
  QueryCommand,
  TransactionCanceledException,
  TransactionConflictException,
  TransactWriteItemsCommand,
  UpdateItemCommand,
  type AttributeValue,
  type TransactWriteItem,
} from "@aws-sdk/client-dynamodb";
import { Agent } from "node:https";
import { rootCertificates } from "node:tls";
import {
  DYNAMO_GATEWAY,
  dynamoHost,
  type DynamoCredentials,
} from "../contracts/dynamo.js";
import {
  ConditionFailed,
  validateWrite,
  type Item,
  type Key,
  type StateTable,
  type WriteOp,
} from "./state-table.js";

const QUERY_PAGE_SIZE = 32;

type Row = Record<string, AttributeValue>;
const keyOf = ({ pk, sk }: Key): Row => ({ pk: { S: pk }, sk: { S: sk } });
const number = (n: number) => ({ N: String(n) });

function decode(row: Row): Item {
  const { pk, sk, rev, body, ttl } = row;
  if (!pk?.S || !sk?.S || !body?.B || !Number.isSafeInteger(Number(rev?.N)))
    throw new Error("Malformed state record");
  return {
    pk: pk.S,
    sk: sk.S,
    rev: Number(rev?.N),
    body: body.B,
    ...(row.rank?.S && { rank: row.rank.S }),
    ...(ttl && { ttl: Number(ttl.N) }),
  };
}

function transactionItem(TableName: string, op: WriteOp): TransactWriteItem {
  function matches(rev: number, body?: Uint8Array) {
    const names: Record<string, string> = { "#rev": "rev" };
    const values: Row = { ":rev": number(rev) };
    let condition = "#rev = :rev";
    if (body) {
      names["#body"] = "body";
      values[":body"] = { B: body };
      condition += " AND #body = :body";
    }
    return {
      ConditionExpression: condition,
      ExpressionAttributeNames: names,
      ExpressionAttributeValues: values,
    };
  }
  switch (op.op) {
    case "delete":
      return { Delete: { TableName, Key: keyOf(op.key) } };
    case "check":
      return {
        ConditionCheck: { TableName, Key: keyOf(op.key), ...matches(op.rev) },
      };
    case "put": {
      const { rev, body, ttl } = op.item;
      return {
        Put: {
          TableName,
          Item: {
            ...keyOf(op.item),
            rev: number(rev),
            ...(op.item.rank && { rank: { S: op.item.rank } }),
            body: { B: body },
            ...(ttl !== undefined && { ttl: number(ttl) }),
          },
          ...(op.if === "absent"
            ? { ConditionExpression: "attribute_not_exists(pk)" }
            : op.if === "always"
              ? {}
              : matches(op.if.rev, op.if.body)),
        },
      };
    }
  }
}

/** Use a single attempt for counters: a timeout may already have counted. */
export function openDynamo(
  region: string,
  tableName: string,
  credentials: DynamoCredentials,
) {
  checkDynamoSettings(region, tableName);
  if (!credentials?.accessKeyId || !credentials.secretAccessKey)
    throw new Error("Missing DynamoDB credentials");
  const { accessKeyId, secretAccessKey } = credentials;
  const hostname = dynamoHost(region);
  const client = new DynamoDBClient({
    credentials: async () => ({ accessKeyId, secretAccessKey }),
    endpoint: `https://${hostname}`,
    accountIdEndpointMode: "disabled",
    region,
    maxAttempts: 1,
    requestHandler: {
      // Change only the dial address. Keep the regional Host, SNI and
      // certificate identity, and use the roots in the measured Node binary.
      httpsAgent: new Agent({
        keepAlive: true,
        maxSockets: 50,
        family: 4,
        lookup: (_name, _options, done) => done(null, DYNAMO_GATEWAY, 4),
        servername: hostname,
        ca: [...rootCertificates],
        rejectUnauthorized: true,
      }),
      connectionTimeout: 2000,
      requestTimeout: 5000,
      throwOnRequestTimeout: true,
    },
  });
  return {
    table: createDynamoStateTable(client, tableName),
    buckets: records(client, tableName),
    close: () => client.destroy(),
  };
}

/** The table and its TTL attribute are provisioned separately. */
export function createDynamoStateTable(
  client: DynamoDBClient,
  TableName: string,
): StateTable {
  return {
    ...records(client, TableName),
    async advance(item, signal) {
      for (let attempt = 0; ; attempt++) {
        signal?.throwIfAborted();
        try {
          await client.send(
            new UpdateItemCommand({
              TableName,
              Key: keyOf(item),
              UpdateExpression: "SET #rank = :rank, #body = :body, #rev = :rev",
              ConditionExpression: "#rank < :rank",
              ReturnValuesOnConditionCheckFailure: "ALL_OLD",
              ExpressionAttributeNames: {
                "#rank": "rank",
                "#body": "body",
                "#rev": "rev",
              },
              ExpressionAttributeValues: {
                ":rank": { S: item.rank },
                ":body": { B: item.body },
                ":rev": number(item.rev),
              },
            }),
            { abortSignal: signal },
          );
          return;
        } catch (error) {
          if (error instanceof ConditionalCheckFailedException)
            return error.Item ? decode(error.Item) : null;
          if (!(error instanceof TransactionConflictException) || attempt >= 10)
            throw error;
          await backoff(attempt, signal);
        }
      }
    },
    async query(pk, prefix, last, before, signal) {
      const items: Item[] = [];
      let cursor: Row | undefined = before
        ? keyOf({ pk, sk: before })
        : undefined;
      do {
        signal?.throwIfAborted();
        const page = await client.send(
          new QueryCommand({
            TableName,
            ConsistentRead: true,
            ExclusiveStartKey: cursor,
            ScanIndexForward: !last,
            Limit: last
              ? Math.min(QUERY_PAGE_SIZE, last - items.length)
              : QUERY_PAGE_SIZE,
            KeyConditionExpression: "pk = :pk AND begins_with(sk, :prefix)",
            ExpressionAttributeValues: {
              ":pk": { S: pk },
              ":prefix": { S: prefix },
            },
          }),
          { abortSignal: signal },
        );
        for (const row of page.Items ?? []) items.push(decode(row));
        cursor = page.LastEvaluatedKey;
      } while (
        cursor &&
        Object.keys(cursor).length &&
        (!last || items.length < last)
      );
      return last ? items.reverse() : items;
    },
    async add(key, by, max, ttl) {
      if (by > 0 && max < 1) return null;
      try {
        const { Attributes } = await client.send(
          new UpdateItemCommand({
            TableName,
            Key: keyOf(key),
            ReturnValues: "UPDATED_NEW",
            UpdateExpression: "SET #ttl = :ttl ADD #n :by",
            ConditionExpression:
              by > 0
                ? "attribute_not_exists(#n) OR #n < :bound"
                : "#n > :bound",
            ExpressionAttributeNames: { "#n": "n", "#ttl": "ttl" },
            ExpressionAttributeValues: {
              ":by": number(by),
              ":ttl": number(ttl),
              ":bound": number(by > 0 ? max : 0),
            },
          }),
        );
        return Number(Attributes!.n!.N);
      } catch (error) {
        if (error instanceof ConditionalCheckFailedException) return null;
        throw error;
      }
    },
  };
}

/** Only the two primitives used by both bounded rate buckets and state. */
function records(
  client: DynamoDBClient,
  TableName: string,
): Pick<StateTable, "get" | "write"> {
  return {
    async get(key, signal) {
      signal?.throwIfAborted();
      const { Item } = await client.send(
        new GetItemCommand({
          TableName,
          Key: keyOf(key),
          ConsistentRead: true,
        }),
        { abortSignal: signal },
      );
      return Item ? decode(Item) : null;
    },
    async write(ops, signal) {
      validateWrite(ops);
      const input = {
        ClientRequestToken: randomUUID(),
        TransactItems: ops.map((op) => transactionItem(TableName, op)),
      };
      for (let attempt = 0; ; attempt++) {
        try {
          signal?.throwIfAborted();
          await client.send(new TransactWriteItemsCommand(input), {
            abortSignal: signal,
          });
          return;
        } catch (error) {
          if (!(error instanceof TransactionCanceledException)) throw error;
          const reasons = error.CancellationReasons ?? [];
          if (
            reasons.some(
              (r) =>
                ![
                  "None",
                  "TransactionConflict",
                  "ConditionalCheckFailed",
                ].includes(r.Code ?? ""),
            )
          )
            throw error;
          const index = reasons.findIndex(
            (r) => r.Code === "ConditionalCheckFailed",
          );
          if (index >= 0) throw new ConditionFailed(index);
          if (
            attempt >= 10 ||
            !reasons.some((r) => r.Code === "TransactionConflict")
          )
            throw error;
          await backoff(attempt, signal);
        }
      }
    },
  };
}

function backoff(attempt: number, signal?: AbortSignal) {
  return sleep(Math.random() * Math.min(200, 5 * 2 ** attempt), undefined, {
    signal,
  });
}
