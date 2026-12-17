/**
 * The hosted server as its image runs it: the built bundle, started with only
 * the files the root `Dockerfile` ships, answers a read of stream data. Needs
 * `npm run build`, as the bundle is not made from the sources here.
 */
import { spawn } from "node:child_process";
import { once } from "node:events";
import { existsSync } from "node:fs";
import { cp, mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { privateKeyToAccount } from "viem/accounts";
import { expect, it } from "vitest";
import {
  buildWeb3SignedHeader,
  MASTER_KEY_MESSAGE,
} from "@opendatalabs/vana-sdk/node";
import { generateMcpGrantee } from "@opendatalabs/personal-server-ts-core/mcp";
import { ServerConfigSchema } from "@opendatalabs/personal-server-ts-core/schemas";
import { cutoverStatusUri } from "@opendatalabs/personal-server-ts-core/sync/account-mode";
import {
  createHostedAccount,
  GATEWAY,
  STORAGE,
} from "./localdb/hosted-account.test-utils.js";
import { linkRuntimePackages } from "./scripts/bundle-verification.js";

const TOKEN = "sandbox-token";
const SCOPE = "pdpp.chatgpt.conversations";
const chainId = 14800;
const owner = privateKeyToAccount(`0x${"31".repeat(32)}`);
const server = privateKeyToAccount(`0x${"32".repeat(32)}`);
const grantee = generateMcpGrantee();
const packageRoot = fileURLToPath(new URL("../", import.meta.url));
const built = join(packageRoot, "dist/bundle/enclave-main.mjs");
const { dependencies } = createRequire(import.meta.url)(
  "../bundle-runtime/package.json",
) as { dependencies: Record<string, string> };

/** The server's config takes no port 0. */
async function freePort(): Promise<number> {
  const probe = createServer().listen(0, "127.0.0.1");
  await once(probe, "listening");
  const { port } = probe.address() as AddressInfo;
  probe.close();
  await once(probe, "close");
  return port;
}

/** What the image holds: the runtime packages and three paths of `dist`. */
async function imageLayout(root: string) {
  await linkRuntimePackages(root, Object.keys(dependencies));
  const dist = join(root, "packages/server/dist");
  await mkdir(dist, { recursive: true });
  for (const path of ["package.json", "bundle", "ui"])
    await cp(join(packageRoot, "dist", path), join(dist, path), {
      recursive: true,
    });
  return join(dist, "bundle/enclave-main.mjs");
}

it.skipIf(!existsSync(built) && !process.env.CI)(
  "answers a stream read from the files its image ships",
  { timeout: 60_000 },
  async () => {
    const root = await mkdtemp(join(tmpdir(), "enclave-bundle-"));
    const masterSignature = await owner.signMessage({
      message: MASTER_KEY_MESSAGE,
    });
    const { contracts } = ServerConfigSchema.parse({
      gateway: { chainId },
    }).gateway;
    const account = await createHostedAccount({
      owner,
      masterSignature,
      drk: `0x${"0d".repeat(32)}`,
      streamRoot: "legacy-v1",
      chainId,
      dataRegistry: contracts.dataRegistry as `0x${string}`,
    });
    const addedAt = "2026-01-21T10:00:00.000Z";
    const records: Record<string, unknown> = {
      [`/v1/builders/${grantee.key.address}`]: {
        id: grantee.key.address,
        ownerAddress: owner.address,
        granteeAddress: grantee.key.address,
        publicKey: grantee.key.publicKey,
        appUrl: "https://assistant.test",
        addedAt,
      },
      "/v1/grants/grant-1": {
        id: "grant-1",
        grantorAddress: owner.address,
        granteeId: grantee.key.address,
        scopes: [SCOPE],
        status: "confirmed",
        addedAt,
        expiresAt: null,
        expired: false,
        revokedAt: null,
        paymentStatus: "paid",
        grantVersion: "1",
      },
      [`/v1/servers/${server.address}`]: {
        id: "server",
        ownerAddress: owner.address,
        revokedAt: null,
      },
    };
    account.remote.intercept = async ({ origin, pathname }) =>
      origin === GATEWAY && records[pathname]
        ? Response.json({ data: records[pathname] })
        : undefined;

    // The Gateway, the storage and the node agent of the sandbox, by path.
    const remote = createServer((request, response) => {
      void (async () => {
        const [, host, rest] = /^\/(\w+)(.*)$/.exec(request.url ?? "")!;
        let answer: Response;
        if (host !== "agent")
          answer = await account.fetch(
            `${host === "storage" ? STORAGE : GATEWAY}${rest}`,
            {
              method: request.method,
              headers: request.headers as Record<string, string>,
            },
          );
        else if (rest === "/agent/v1/storage/reads/sign")
          answer = Response.json({ authorization: "Web3Signed storage" });
        else if (rest === "/agent/v1/cutover/reads/sign")
          answer = Response.json({
            authorization: await buildWeb3SignedHeader({
              signMessage: (message) => server.signMessage({ message }),
              aud: GATEWAY,
              method: "GET",
              uri: cutoverStatusUri(owner.address),
            }),
          });
        else answer = new Response(null, { status: 404 });
        response.writeHead(answer.status, Object.fromEntries(answer.headers));
        response.end(Buffer.from(await answer.arrayBuffer()));
      })().catch((error: unknown) => {
        response.writeHead(500);
        response.end(String(error));
      });
    });
    let child: ReturnType<typeof spawn> | undefined;
    let output = "";
    try {
      await account.collect("chatgpt", {
        conversations: [{ id: "c1", title: "Cedar planter notes" }],
      });
      account.remote.receipt = await account.switchReceipt();
      remote.listen(0, "127.0.0.1");
      await once(remote, "listening");
      const { port } = remote.address() as AddressInfo;
      const here = `http://127.0.0.1:${port}`;

      const entry = await imageLayout(root);
      // The server takes only https addresses; this sends them to `remote`.
      const redirect = join(root, "redirect.mjs");
      await writeFile(
        redirect,
        `const fetch = globalThis.fetch;
globalThis.fetch = (input, init) => fetch(String(input)
  .replace("${GATEWAY}", "${here}/gateway")
  .replace("${STORAGE}", "${here}/storage"), init);\n`,
      );
      await mkdir(join(root, "data"));
      const serverPort = await freePort();
      await writeFile(
        join(root, "data/config.json"),
        JSON.stringify({ server: { port: serverPort } }),
      );
      child = spawn(
        process.execPath,
        ["--import", pathToFileURL(redirect).href, entry],
        {
          cwd: root,
          stdio: ["ignore", "pipe", "pipe"],
          env: {
            PATH: process.env.PATH,
            HOME: join(root, "data"),
            ENCLAVE_MODE: "true",
            PERSONAL_SERVER_ROOT_PATH: join(root, "data"),
            PS_ACCESS_TOKEN: TOKEN,
            PS_SERVER_ADDRESS: server.address,
            PS_SERVER_PUBLIC_KEY: server.publicKey,
            ENCLAVE_AGENT_URL: `${here}/agent`,
            VANA_MASTER_KEY_SIGNATURE: masterSignature,
            CHAIN_ID: String(chainId),
            GATEWAY_URL: GATEWAY,
            STORAGE_API_URL: STORAGE,
            HOSTED_STREAM_READS: "true",
          },
        },
      );
      const read = (chunk: Buffer) => (output += chunk.toString());
      child.stdout!.on("data", read);
      child.stderr!.on("data", read);
      const base = `http://127.0.0.1:${serverPort}`;
      const answers = () =>
        fetch(`${base}/health`).then(
          ({ ok }) => ok,
          () => false,
        );
      while (!(await answers())) {
        if (child.exitCode !== null)
          throw new Error(`the server ended with ${child.exitCode}\n${output}`);
        await new Promise((resolve) => setTimeout(resolve, 100));
      }
      const response = await fetch(`${base}/enclave/v1/mcp`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${TOKEN}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          owner: owner.address,
          connection: {
            id: "connection",
            displayName: "Claude",
            granteeAddress: grantee.key.address,
            granteePublicKey: grantee.key.publicKey,
            encryptedGranteePrivateKey: grantee.key.encryptedPrivateKey,
            tokenHash: "00",
            status: "approved",
            grants: [{ grantId: "grant-1", scopes: [SCOPE] }],
            createdAt: addedAt,
          },
          request: {
            jsonrpc: "2.0",
            id: 1,
            method: "tools/call",
            params: { name: "read_scope", arguments: { scope: SCOPE } },
          },
        }),
      });
      const answer = await response.text();
      expect(answer, output).toContain("Cedar planter notes");
    } finally {
      if (child && child.exitCode === null) {
        child.kill("SIGKILL");
        await once(child, "exit");
      }
      remote.closeAllConnections();
      remote.close();
      await account.close();
      await rm(root, { recursive: true, force: true });
    }
  },
);
