import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import {
  BUILD_IDENTITY_FILE,
  parseEmbeddedBuildIdentity,
  readBuildIdentity,
  type BuildIdentitySources,
} from "./build-identity.js";

const WRITER = join(
  dirname(fileURLToPath(import.meta.url)),
  "..",
  "write-build-identity.mjs",
);
const COMMIT = "0123456789abcdef0123456789abcdef01234567";

const dirs: string[] = [];
function tempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "ps-build-identity-"));
  dirs.push(dir);
  return dir;
}
afterEach(() => {
  for (const dir of dirs.splice(0))
    rmSync(dir, { recursive: true, force: true });
});

function git(cwd: string, ...args: string[]): string {
  return execFileSync(
    "git",
    ["-c", "user.name=t", "-c", "user.email=t@localhost", ...args],
    { cwd, encoding: "utf8" },
  );
}

/** Real file system and real git, as at start-up, with the module placed at `modulePath`. */
function realSources(modulePath: string): BuildIdentitySources {
  return {
    moduleUrl: pathToFileURL(modulePath).href,
    readFile: (path) => {
      try {
        return readFileSync(path, "utf8");
      } catch {
        return undefined;
      }
    },
    git: (args) => {
      try {
        return execFileSync("git", [...args], {
          encoding: "utf8",
          stdio: ["ignore", "pipe", "ignore"],
        });
      } catch {
        return undefined;
      }
    },
  };
}

function runWriter(
  dir: string,
  env: Record<string, string>,
  cwd?: string,
): { status: number; output: string } {
  try {
    const output = execFileSync(process.execPath, [WRITER, dir], {
      env: { PATH: process.env.PATH ?? "", ...env },
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
      ...(cwd ? { cwd } : {}),
    });
    return { status: 0, output };
  } catch (error) {
    const e = error as { status: number; stderr: string };
    return { status: e.status, output: e.stderr };
  }
}

function gitCheckout(): { root: string; module: string } {
  const root = tempDir();
  git(root, "init", "-q");
  writeFileSync(join(root, "module.ts"), "export {};\n");
  writeFileSync(join(root, ".gitignore"), "dist/\n");
  git(root, "add", "module.ts", ".gitignore");
  git(root, "commit", "-q", "-m", "one");
  return { root, module: join(root, "module.ts") };
}

describe("build identity: embedded (packaged build)", () => {
  it("the build step writes the commit it is given, and the server reads it back", () => {
    const dist = tempDir();
    const written = runWriter(dist, {
      PERSONAL_SERVER_BUILD_COMMIT: COMMIT,
      PERSONAL_SERVER_BUILD_DIRTY: "false",
    });
    expect(written.status).toBe(0);
    expect(
      readBuildIdentity(realSources(join(dist, "build-identity.js"))),
    ).toEqual({ commit: COMMIT, dirty: false, source: "embedded" });
  });

  it("the embedded value wins over git in the same checkout", () => {
    const { root } = gitCheckout();
    const dist = join(root, "dist");
    expect(
      runWriter(dist, {
        PERSONAL_SERVER_BUILD_COMMIT: COMMIT,
        PERSONAL_SERVER_BUILD_DIRTY: "true",
      }).status,
    ).toBe(0);
    expect(readBuildIdentity(realSources(join(dist, "index.js")))).toEqual({
      commit: COMMIT,
      dirty: true,
      source: "embedded",
    });
  });

  it("the build step refuses a commit without a dirty flag, and never defaults one", () => {
    const dist = tempDir();
    const written = runWriter(dist, { PERSONAL_SERVER_BUILD_COMMIT: COMMIT });
    expect(written.status).not.toBe(0);
    expect(written.output).toContain("PERSONAL_SERVER_BUILD_DIRTY");
    expect(
      readBuildIdentity(realSources(join(dist, "index.js"))),
    ).toBeUndefined();
  });

  it("a malformed embedded file is not used", () => {
    expect(parseEmbeddedBuildIdentity("{")).toBeUndefined();
    expect(
      parseEmbeddedBuildIdentity(
        JSON.stringify({ commit: "abc", dirty: false }),
      ),
    ).toBeUndefined();
    expect(
      parseEmbeddedBuildIdentity(JSON.stringify({ commit: COMMIT })),
    ).toBeUndefined();
    expect(
      parseEmbeddedBuildIdentity(
        JSON.stringify({ commit: COMMIT, dirty: "no" }),
      ),
    ).toBeUndefined();
  });
});

describe("build identity: git (run from a checkout)", () => {
  it("reports HEAD and a clean tree", () => {
    const { root, module } = gitCheckout();
    const head = git(root, "rev-parse", "HEAD").trim();
    expect(readBuildIdentity(realSources(module))).toEqual({
      commit: head,
      dirty: false,
      source: "git",
    });
  });

  it("a changed tracked file marks the build dirty; an untracked file does not", () => {
    const { root, module } = gitCheckout();
    writeFileSync(join(root, "launcher-boot.mts"), "// untracked\n");
    expect(readBuildIdentity(realSources(module))?.dirty).toBe(false);
    writeFileSync(module, "export const changed = 1;\n");
    expect(readBuildIdentity(realSources(module))?.dirty).toBe(true);
  });

  it("the build step in a checkout records HEAD from git", () => {
    const { root } = gitCheckout();
    const head = git(root, "rev-parse", "HEAD").trim();
    // The writer reads git from its own directory; copy it into the checkout.
    const writer = join(root, "write-build-identity.mjs");
    writeFileSync(writer, readFileSync(WRITER, "utf8"));
    git(root, "add", "write-build-identity.mjs");
    git(root, "commit", "-q", "-m", "writer");
    const committed = git(root, "rev-parse", "HEAD").trim();
    expect(committed).not.toBe(head);
    const dist = join(root, "dist");
    const run = execFileSync(process.execPath, [writer, dist], {
      env: { PATH: process.env.PATH ?? "" },
      encoding: "utf8",
    });
    expect(run).toContain(committed);
    expect(readBuildIdentity(realSources(join(dist, "index.js")))).toEqual({
      commit: committed,
      dirty: false,
      source: "embedded",
    });
  });
});

describe("build identity: neither known", () => {
  it("no embedded file and no repository: absent", () => {
    const dir = tempDir();
    expect(
      readBuildIdentity(realSources(join(dir, "index.js"))),
    ).toBeUndefined();
  });

  it("a module git does not track (compiled output, or an installed package): absent, not the enclosing repository's commit", () => {
    const { root } = gitCheckout();
    expect(
      readBuildIdentity(realSources(join(root, "dist", "index.js"))),
    ).toBeUndefined();
  });

  it("the build step with no commit and no git writes nothing and removes an old file", () => {
    const dist = tempDir();
    writeFileSync(
      join(dist, BUILD_IDENTITY_FILE),
      JSON.stringify({ commit: COMMIT, dirty: false }),
    );
    const outside = tempDir();
    const writer = join(outside, "write-build-identity.mjs");
    writeFileSync(writer, readFileSync(WRITER, "utf8"));
    const run = execFileSync(process.execPath, [writer, dist], {
      env: { PATH: process.env.PATH ?? "" },
      encoding: "utf8",
    });
    expect(run).toContain("unknown");
    expect(
      readBuildIdentity(realSources(join(dist, "index.js"))),
    ).toBeUndefined();
  });

  it("git failing outright: absent", () => {
    const dir = tempDir();
    expect(
      readBuildIdentity({
        moduleUrl: pathToFileURL(join(dir, "index.js")).href,
        readFile: () => undefined,
        git: () => undefined,
      }),
    ).toBeUndefined();
  });
});
