import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

/**
 * Which build of the server is running: the commit it was built from and
 * whether tracked files differed from that commit.
 *
 * - `embedded`: a packaged build. Its build step wrote
 *   `build-identity.json` beside the compiled module
 *   (packages/server/write-build-identity.mjs).
 * - `git`: a run from a checkout, read from git once at start-up.
 *
 * When neither is known the server reports no build. It never guesses one.
 * `dirty` counts tracked files only, as `git describe --dirty` does, so an
 * untracked file in the checkout does not mark the build dirty.
 */
export interface BuildIdentity {
  readonly commit: string;
  readonly dirty: boolean;
  readonly source: "embedded" | "git";
}

/** The file a packaged build writes beside its compiled modules. */
export const BUILD_IDENTITY_FILE = "build-identity.json";

const COMMIT = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/u;

export interface BuildIdentitySources {
  /** `import.meta.url` of the module that asks; the embedded file and the checkout are found from it. */
  readonly moduleUrl: string;
  readonly readFile: (path: string) => string | undefined;
  /** Output of `git <args>`, or undefined when git fails or is absent. */
  readonly git: (args: readonly string[]) => string | undefined;
}

const defaultSources: BuildIdentitySources = {
  moduleUrl: import.meta.url,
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
        timeout: 5_000,
      });
    } catch {
      return undefined;
    }
  },
};

/** The embedded identity, if the file exists and holds exactly a commit and a dirty flag. */
export function parseEmbeddedBuildIdentity(
  text: string,
): BuildIdentity | undefined {
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    return undefined;
  }
  if (typeof value !== "object" || value === null) return undefined;
  const { commit, dirty } = value as { commit?: unknown; dirty?: unknown };
  if (typeof commit !== "string" || !COMMIT.test(commit)) return undefined;
  if (typeof dirty !== "boolean") return undefined;
  return { commit, dirty, source: "embedded" };
}

function gitBuildIdentity(
  sources: BuildIdentitySources,
  modulePath: string,
): BuildIdentity | undefined {
  const dir = dirname(modulePath);
  // The module itself must be tracked by the repository git finds. Otherwise
  // git would answer for some enclosing repository (an app that installed
  // this package, or a checkout whose compiled output is ignored).
  const tracked = sources.git([
    "-C",
    dir,
    "ls-files",
    "--error-unmatch",
    "--",
    basename(modulePath),
  ]);
  if (tracked === undefined) return undefined;
  const commit = sources.git(["-C", dir, "rev-parse", "HEAD"])?.trim();
  if (commit === undefined || !COMMIT.test(commit)) return undefined;
  const status = sources.git([
    "-C",
    dir,
    "status",
    "--porcelain",
    "--untracked-files=no",
  ]);
  if (status === undefined) return undefined;
  return { commit, dirty: status.trim().length > 0, source: "git" };
}

/** Read once at start-up: the embedded value first, then git, else undefined. */
export function readBuildIdentity(
  sources: BuildIdentitySources = defaultSources,
): BuildIdentity | undefined {
  let modulePath: string;
  try {
    modulePath = fileURLToPath(sources.moduleUrl);
  } catch {
    return undefined;
  }
  const embedded = sources.readFile(
    join(dirname(modulePath), BUILD_IDENTITY_FILE),
  );
  if (embedded !== undefined) {
    const parsed = parseEmbeddedBuildIdentity(embedded);
    if (parsed) return parsed;
  }
  return gitBuildIdentity(sources, modulePath);
}
