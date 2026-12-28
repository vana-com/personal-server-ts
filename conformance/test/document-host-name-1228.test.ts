// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The quick-tunnel service once began to give names with one more label (a-b.z1.trycloudflare.com). The document host did
// not read such a name, so a tunnel that answered at once was dropped as one without a name.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const script = fileURLToPath(new URL("../scripts/document-host.sh", import.meta.url));

for (const name of ["one-two.trycloudflare.com", "one-two.z1.trycloudflare.com"]) {
  test(`the document host becomes ready on ${name}`, { skip: process.platform !== "linux" && "needs /proc, flock and setsid" }, () => {
    const root = mkdtempSync(join(tmpdir(), "document-host-"));
    const state = join(root, "state");
    const tool = (file: string, body: string) => {
      writeFileSync(join(root, file), `#!/usr/bin/env bash\n${body}\n`);
      chmodSync(join(root, file), 0o755);
    };
    tool("cloudflared", `echo "INF |  https://${name}  |" >&2; exec sleep 60`);
    // Only the local server and this tunnel's own name answer.
    tool("curl", `case "\${@: -1}" in http://127.0.0.1:*/ready|https://${name}/ready) exit 0 ;; esac; exit 6`);
    const env = { ...process.env, PATH: `${root}:${process.env.PATH}`, PDPP_DOCUMENT_HOST_WAIT: "15", PORT: "18791" };
    try {
      const started = spawnSync("bash", [script, "start", state], { encoding: "utf8", env, timeout: 60_000 });
      assert.equal(started.status, 0, started.stderr);
      assert.equal(JSON.parse(readFileSync(started.stdout.trim(), "utf8")).origin, `https://${name}`);
    } finally {
      spawnSync("bash", [script, "stop", state], { env, timeout: 30_000 });
    }
  });
}
