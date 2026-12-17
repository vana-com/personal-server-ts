import {
  retrieveDeclaration as retrieveWithTransport,
  type DeclarationFetcher,
  type DeclarationResult,
  type DeclarationTrustPolicy,
} from "./declaration.js";
import {
  createPinnedDeclarationFetcher,
  type DeclarationResolver,
} from "./declaration-pinned-fetch.js";

/** The Node entry retains the pinned default. Browser-capable code injects a transport. */
export function retrieveDeclaration(
  url: string,
  expectedSourceId: string,
  policy: DeclarationTrustPolicy,
  options: {
    fetcher?: DeclarationFetcher;
    expectedDigest?: string;
    resolver?: DeclarationResolver;
  } = {},
): Promise<DeclarationResult> {
  const fetcher: DeclarationFetcher =
    options.fetcher ??
    (policy.allowInsecureForTesting
      ? (u, init) => fetch(u, init)
      : createPinnedDeclarationFetcher({ resolver: options.resolver }));
  return retrieveWithTransport(url, expectedSourceId, policy, {
    expectedDigest: options.expectedDigest,
    fetcher,
  });
}
