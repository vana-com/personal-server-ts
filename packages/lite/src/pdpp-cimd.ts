import {
  MAX_CLIENT_DOCUMENT_BYTES,
  resolveUrlHostedClientIdentity,
} from "@opendatalabs/personal-server-ts-core/pdpp/browser";

const CIMD_TIMEOUT_MS = 5_000;

export function resolveLitePdppClient(
  clientId: string,
  fetcher?: typeof fetch,
) {
  return resolveUrlHostedClientIdentity({
    clientId,
    policy: { allowAnyHttpsHost: true },
    async fetcher(url) {
      // Node hosts need their own SSRF-safe transport. A browser uses CORS
      // with no credentials, and rejects redirects to avoid unvalidated hops.
      if (!fetcher && typeof self === "undefined") return null;
      const response = await (fetcher ?? fetch)(url, {
        redirect: "error",
        credentials: "omit",
        mode: "cors",
        referrerPolicy: "no-referrer",
        cache: "no-store",
        headers: { Accept: "application/json" },
        signal: AbortSignal.timeout(CIMD_TIMEOUT_MS),
      });
      const finalUrl = response.url || url;
      const reader = response.body?.getReader();
      if (!reader) return { status: response.status, body: "", finalUrl };
      const buffer = new Uint8Array(MAX_CLIENT_DOCUMENT_BYTES);
      let length = 0;
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          if (length + value.byteLength > buffer.byteLength) {
            void reader.cancel().catch(() => undefined);
            throw new Error("client_id document exceeds the 64 KiB limit");
          }
          buffer.set(value, length);
          length += value.byteLength;
        }
      } finally {
        reader.releaseLock();
      }
      return {
        status: response.status,
        body: new TextDecoder("utf-8", { fatal: true }).decode(
          buffer.subarray(0, length),
        ),
        finalUrl,
      };
    },
  });
}
