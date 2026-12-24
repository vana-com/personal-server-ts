// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
import { appendFileSync, mkdirSync, readFileSync } from "node:fs";
import { createServer } from "node:http";
import { join } from "node:path";

const [docroot, portText] = process.argv.slice(2);
const port = Number(portText);
if (!docroot || !Number.isInteger(port) || port < 1 || port > 65535) {
  console.error("usage: conformance/scripts/document-host-server.mjs <docroot> <port>");
  process.exit(64);
}
const PROBE_HEADER = "x-conformance-readiness-probe";
const DOCUMENT_PATH = /^\/r\/[A-Za-z0-9-]{8,64}\/[A-Za-z0-9._-]{1,128}$/u;
mkdirSync(join(docroot, "r"), { recursive: true });
mkdirSync(join(docroot, "log"), { recursive: true });

const logName = (path) => join(docroot, "log", `${path.slice(1).replaceAll("/", "__")}.log`);
createServer((request, response) => {
  let path;
  try {
    path = new URL(request.url ?? "/", "http://local").pathname;
  } catch {
    response.writeHead(400).end();
    return;
  }
  if (request.method !== "GET" && request.method !== "HEAD") {
    response.writeHead(405).end();
    return;
  }
  if (path === "/ready") {
    response.writeHead(200, { "content-type": "text/plain" }).end("ready");
    return;
  }
  if (!DOCUMENT_PATH.test(path) || path.includes("..")) {
    response.writeHead(404).end();
    return;
  }
  if (request.method === "GET" && request.headers[PROBE_HEADER] === undefined) {
    const requester = request.headers["cf-connecting-ip"] ?? request.socket.remoteAddress ?? "unknown";
    const line = JSON.stringify({ at: new Date().toISOString(), path, requester, agent: request.headers["user-agent"] ?? "" });
    try {
      appendFileSync(logName(path), `${line}\n`);
      appendFileSync(join(docroot, "access.log"), `${line}\n`);
    } catch {
      // Logging failure must not change the served document.
    }
  }
  let body;
  try {
    body = readFileSync(join(docroot, path));
  } catch {
    response.writeHead(404).end();
    return;
  }
  response.writeHead(200, { "content-type": "application/json", "cache-control": "no-store" }).end(body);
}).listen(port, "127.0.0.1", () => console.error("document-host-server: listening"));
