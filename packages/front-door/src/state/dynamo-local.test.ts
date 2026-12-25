import { randomUUID } from "node:crypto";
import { CreateTableCommand, DynamoDBClient } from "@aws-sdk/client-dynamodb";
import { afterAll, describe } from "vitest";
import { describeTwoDoors } from "../front/two-doors.test-utils.js";
import { createDynamoStateTable } from "./dynamo.js";
import { describeSharedState } from "./shared-contract.test-utils.js";
import { describeSignInRaces } from "./sign-in-races.test-utils.js";
import { describeStateTableContract } from "./state-table-contract.test-utils.js";

// This test can only address the ephemeral Linux CI service. Its endpoint and
// dummy signer are deliberately independent of the environment and AWS profiles.
describe.runIf(
  process.platform === "linux" && process.env.DYNAMODB_LOCAL_TEST === "1",
)("DynamoDB Local", () => {
  const client = new DynamoDBClient({
    region: "us-east-1",
    endpoint: "http://127.0.0.1:8000",
    maxAttempts: 1,
    credentials: { accessKeyId: "local", secretAccessKey: "local" },
  });
  afterAll(() => client.destroy());
  async function open() {
    const TableName = "test-" + randomUUID();
    await client.send(
      new CreateTableCommand({
        TableName,
        BillingMode: "PAY_PER_REQUEST",
        AttributeDefinitions: [
          { AttributeName: "pk", AttributeType: "S" },
          { AttributeName: "sk", AttributeType: "S" },
        ],
        KeySchema: [
          { AttributeName: "pk", KeyType: "HASH" },
          { AttributeName: "sk", KeyType: "RANGE" },
        ],
      }),
    );
    return createDynamoStateTable(client, TableName);
  }
  describeStateTableContract("DynamoDB Local", open);
  describeSharedState("DynamoDB Local", open);
  describeTwoDoors("DynamoDB Local", open);
  describeSignInRaces("DynamoDB Local", open, { timeout: 600_000 });
});
