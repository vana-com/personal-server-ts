export interface DynamoCredentials {
  accessKeyId: string;
  secretAccessKey: string;
}

/** The SDK signs for this name and the launcher forwards only to this name. */
export function dynamoHost(region: string): string {
  if (!/^[a-z]{2}(-[a-z]+)+-\d+$/.test(region))
    throw new Error("Invalid DynamoDB region");
  return `dynamodb.${region}.amazonaws.com`;
}

export const DYNAMO_GATEWAY = "10.9.1.1";
