import { parsePersonSettings } from "../person/settings.js";
import { checkDynamoSettings, checkMinimumEra } from "../state/settings.js";
import type { FrontSettings } from "./service.js";

export function checkTokenSha256(value: string): void {
  if (typeof value !== "string" || !/^[0-9a-f]{64}$/.test(value))
    throw new Error("The agent token is given as 64 hex characters of SHA-256");
}

export function checkHttpsSettings(settings: FrontSettings): void {
  const {
    origin,
    approvalUrl,
    connectionOrigins = [],
    allowedRedirectUris,
    gatewayUrl,
  } = settings;
  if (
    new URL(origin).origin !== origin ||
    !Array.isArray(allowedRedirectUris) ||
    !allowedRedirectUris.length ||
    [
      origin,
      approvalUrl,
      ...allowedRedirectUris,
      gatewayUrl,
      settings.storageUrl,
    ].some((u) => typeof u !== "string" || new URL(u).protocol !== "https:")
  )
    throw new Error("Expected HTTPS settings");
  // Compared literally with a browser's Origin header, so take only that form.
  if (
    !Array.isArray(connectionOrigins) ||
    connectionOrigins.some(
      (value) =>
        typeof value !== "string" ||
        !value.startsWith("https://") ||
        value.includes("*") ||
        new URL(value).origin !== value,
    )
  )
    throw new Error("Expected exact HTTPS connection origins");
}

/** Parse the measured guest document before contacting the host or keeper. */
export function parseFrontSettings(value: unknown): FrontSettings {
  const {
    gateway: { url: gatewayUrl, ...gatewayConfig },
    storageUrl,
  } = parsePersonSettings(value);
  const settings = {
    ...(value as FrontSettings),
    gatewayUrl,
    gatewayConfig,
    storageUrl,
  };
  checkHttpsSettings(settings);
  checkTokenSha256(settings.tokenSha256);
  checkMinimumEra(settings.minimumEra);
  if (settings.dynamo !== undefined)
    checkDynamoSettings(settings.dynamo.region, settings.dynamo.tableName);
  if (!Number.isSafeInteger(settings.spare) || settings.spare < 0)
    throw new Error("Expected a nonnegative spare count");
  return settings;
}
