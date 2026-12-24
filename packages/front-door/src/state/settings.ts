export function checkMinimumEra(minimumEra: number): void {
  if (!Number.isSafeInteger(minimumEra) || minimumEra < 1)
    throw new Error("minimumEra is a whole number from 1");
}

export function checkDynamoSettings(region: string, tableName: string): void {
  if (
    typeof region !== "string" ||
    !region ||
    typeof tableName !== "string" ||
    !tableName
  )
    throw new Error("Missing DynamoDB settings");
}
