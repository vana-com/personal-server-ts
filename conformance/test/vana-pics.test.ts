// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const configPath = fileURLToPath(new URL("../vana-personal-server.target.json", import.meta.url));
const helper = new URL("../scripts/vana-pics.mjs", import.meta.url).href;
const worksheets = new URL("./cli/worksheets.ts", import.meta.resolve("@pdpp/conformance-suite")).href;

test("the Vana run worksheet loads on the pinned suite without copying fixture configuration", async () => {
  const { writeVanaPics } = await import(helper);
  const { readRunWorksheets, verifyWorksheetTarget } = await import(worksheets);
  const raw = JSON.parse(await readFile(configPath, "utf8"));
  const env = {
    PDPP_VANA_ACCOUNT_URL: "https://example.invalid",
    PDPP_VANA_ACCOUNT_SESSION: "synthetic-account-session",
    PDPP_VANA_OWNER_KEY: "synthetic-owner",
    PDPP_VANA_ACCOUNT_CHECKOUT: "/synthetic/checkout",
  };
  const dir = await mkdtemp(join(tmpdir(), "vana-pics-"));
  try {
    const pics = join(dir, "pics.yaml");
    writeVanaPics(configPath, pics, env);
    const worksheet = readRunWorksheets({ pics, directory: dir });
    verifyWorksheetTarget(worksheet, { roles: raw.roles });
    assert.equal(Object.keys(worksheet.pics.answers).length, 22);
    assert.equal(worksheet.pics.answers["separated-topology"], false);
    assert.equal(worksheet.pics.answers["multi-instance"], true);
    assert.equal(worksheet.pics.answers["owner-narrowing"], true);
    // Answered offered by the written declaration (kit 93321a763): the authorization server selects and binds
    // declaration text by ui_locales.
    assert.equal(worksheet.pics.answers["localized-review"], true);
    assert.equal(worksheet.pics.answers.views, true);
    // The adapter flag is its own statement: true because the launcher's boot declaration defines the source-level
    // view artist_basics, which `declaredViews` reads through src/vana-ps-views.ts.
    assert.equal(raw.capabilities.views, true, "the adapter flag follows the PICS answer: the boot declaration defines a view");
    assert.equal(worksheet.pics.answers.par, true);
    for (const value of Object.values(env)) assert.ok(!(await readFile(pics, "utf8")).includes(value));

    const direct = join(dir, "direct.yaml");
    writeVanaPics(configPath, direct, { ...env, PDPP_VANA_PAGE: "off" });
    const directWorksheet = readRunWorksheets({ pics: direct, directory: dir });
    assert.equal(directWorksheet.pics.answers.par, false);
    assert.equal(directWorksheet.pics.answers["owner-narrowing"], true);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
