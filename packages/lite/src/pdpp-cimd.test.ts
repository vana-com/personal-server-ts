import { expect, it, vi } from "vitest";
import { resolveLitePdppClient } from "./pdpp-cimd.js";

const CLIENT = "https://app.example/client.json";
const REDIRECT = "https://app.example/callback";

it("refuses an untrusted client id before making a request", async () => {
  const fetcher = vi.fn<typeof fetch>();
  for (const target of [
    "http://app.example/client.json",
    "https://127.1/cimd",
    "https://[::1]/cimd",
  ]) {
    expect(await resolveLitePdppClient(target, fetcher)).toMatchObject({
      ok: false,
      failure: { code: "untrusted_client_url" },
    });
  }
  expect(fetcher).not.toHaveBeenCalled();
});

it("requires an exact identity and a declared redirect", async () => {
  const fetchClient = (document: unknown) => async () =>
    Response.json(document);
  expect(
    await resolveLitePdppClient(
      CLIENT,
      fetchClient({
        client_id: CLIENT,
        redirect_uris: [REDIRECT],
      }),
    ),
  ).toMatchObject({
    ok: true,
    policy: { client_id: CLIENT, redirect_uris: [REDIRECT] },
  });
  for (const doc of [
    { client_id: "https://app.example/other", redirect_uris: [REDIRECT] },
    { client_id: CLIENT, redirect_uris: [] },
  ]) {
    expect(await resolveLitePdppClient(CLIENT, fetchClient(doc))).toMatchObject(
      { ok: false },
    );
  }
});

it("cancels the response stream once the 64 KiB byte budget is exceeded", async () => {
  const cancel = vi.fn();
  const encoder = new TextEncoder();
  const response = new Response(
    new ReadableStream({
      start(controller) {
        controller.enqueue(encoder.encode("{"));
        controller.enqueue(encoder.encode("é".repeat(32 * 1024)));
      },
      cancel,
    }),
  );
  expect(
    await resolveLitePdppClient(CLIENT, async () => response),
  ).toMatchObject({
    ok: false,
    failure: { message: expect.stringContaining("64 KiB") },
  });
  expect(cancel).toHaveBeenCalledTimes(1);
});
