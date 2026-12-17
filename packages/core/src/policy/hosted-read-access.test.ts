import { describe, expect, it } from "vitest";
import {
  controlScope,
  logScope,
  streamScope,
} from "@opendatalabs/personal-server-ts-stream-sync";
import { createHostedReadAccess } from "./hosted-read-access.js";

const OWNER = "0xAbCdEf0123456789aBcDeF0123456789AbCdEf01";
const OTHER = "0x1111111111111111111111111111111111111111";
const CHAIN = 14800;
const HASH = "ab".repeat(32);
const NS = "0123456789abcdef";
const PREFIX = `/v1/chains/${CHAIN}/blobs/${OWNER.toLowerCase()}/`;

const accessTo = (...scopes: string[]) =>
  createHostedReadAccess({
    owner: OWNER,
    chainId: CHAIN,
    grants: scopes.map((scope) => ({ scopes: [scope] })),
  });
/** The path the storage adapter asks for. */
const pathOf = (scope: string, name: string) =>
  `${PREFIX}${encodeURIComponent(scope)}/${encodeURIComponent(name)}`;
const segment = (connector: string, ns = "") =>
  pathOf(logScope(connector, ns), `s-${HASH}`);

describe("the sources of a request's grants", () => {
  it.each([
    [["pdpp.chatgpt.conversations"], ["chatgpt"]],
    [["pdpp.chatgpt.*"], ["chatgpt"]],
    // Every connector that is declared under the name, and one of that name.
    [["pdpp.claude.conversations"], ["anthropic", "anthropic-live", "claude"]],
    // A name from before stream sync.
    [["chatgpt.conversations"], ["chatgpt"]],
    [["memory.claude"], []],
    [["pdpp.unheard_of.things"], ["unheard_of"]],
    [
      ["pdpp.chatgpt.messages", "pdpp.spotify.saved_tracks"],
      ["chatgpt", "spotify"],
    ],
    // Neither a write grant nor a private name opens a source.
    [["write:pdpp.chatgpt.conversations", "write:memory.claude"], []],
    [["pdpp.vana-system-access-v1.events", "vana.system.access"], []],
    [["pdpp.vana-system-access-v1.*"], []],
    [[logScope("chatgpt", ""), controlScope("chatgpt", "")], []],
    [[], []],
  ])("of %j are %j", (scopes, sources) => {
    expect([...accessTo(...scopes).sources].sort()).toEqual(sources);
  });

  it.each(["*", "pdpp.*"])("of %s are all", (scope) => {
    expect(accessTo(scope).sources).toBe("all");
  });

  it("lists the scopes whose old files may be read", () => {
    expect(
      accessTo("memory.*", "write:memory.claude", "memory.*", "vana.system.a")
        .files,
    ).toEqual(["memory.*"]);
  });
});

describe("the paths a request may read", () => {
  it("are the log and control files of a granted source, in every namespace", () => {
    const { mayReadPath } = accessTo("pdpp.chatgpt.conversations");
    for (const ns of ["", NS]) {
      for (const kind of ["s", "q", "v"])
        expect(
          mayReadPath(pathOf(logScope("chatgpt", ns), `${kind}-${HASH}`)),
        ).toBe(true);
      expect(
        mayReadPath(pathOf(controlScope("chatgpt", ns), `h-${HASH}`)),
      ).toBe(true);
    }
  });

  it("follow the names a source had before and has now", () => {
    for (const scope of ["pdpp.claude.conversations", "pdpp.claude.*"]) {
      expect(accessTo(scope).mayReadPath(segment("anthropic"))).toBe(true);
      expect(accessTo(scope).mayReadPath(segment("chatgpt"))).toBe(false);
    }
    expect(
      accessTo("chatgpt.conversations").mayReadPath(segment("chatgpt")),
    ).toBe(true);
  });

  it("are the old files of a granted scope, by version", () => {
    const { mayReadPath } = accessTo("instagram.profile", "memory.*");
    expect(mayReadPath(pathOf("instagram.profile", "7"))).toBe(true);
    expect(mayReadPath(pathOf("memory.claude", "12"))).toBe(true);
    expect(mayReadPath(pathOf("instagram.posts", "7"))).toBe(false);
    expect(mayReadPath(pathOf("memory", "7"))).toBe(false);
  });

  it("are not those of a source or a scope no grant names", () => {
    const { mayReadPath } = accessTo("pdpp.chatgpt.conversations");
    expect(mayReadPath(segment("spotify"))).toBe(false);
    expect(mayReadPath(segment("chatgpt2"))).toBe(false);
    expect(mayReadPath(pathOf(controlScope("spotify", ""), `h-${HASH}`))).toBe(
      false,
    );
    expect(mayReadPath(pathOf("pdpp.chatgpt.messages", "7"))).toBe(false);
    expect(accessTo().mayReadPath(segment("chatgpt"))).toBe(false);
    expect(
      accessTo("write:pdpp.chatgpt.conversations").mayReadPath(
        segment("chatgpt"),
      ),
    ).toBe(false);
  });

  it("never hold this server's own records, even for a grant to everything", () => {
    for (const grant of ["*", "pdpp.*", "pdpp.vana-system-access-v1.*"]) {
      const { mayReadPath } = accessTo(grant);
      expect(mayReadPath(segment("vana-system-access-v1"))).toBe(false);
      expect(mayReadPath(segment("vana-system-access-v1", NS))).toBe(false);
      expect(mayReadPath(pathOf("vana.system.access", "1"))).toBe(false);
      expect(
        mayReadPath(pathOf("pdpp.vana-system-access-v1.events", "1")),
      ).toBe(false);
    }
    expect(accessTo("*").mayReadPath(segment("chatgpt"))).toBe(true);
  });

  it("are not another owner's, nor another chain's", () => {
    const { mayReadPath } = accessTo("*");
    const path = segment("chatgpt");
    expect(mayReadPath(path)).toBe(true);
    expect(mayReadPath(path.replace(OWNER.toLowerCase(), OTHER))).toBe(false);
    expect(mayReadPath(path.replace(OWNER.toLowerCase(), OWNER))).toBe(false);
    expect(mayReadPath(path.replace(`/${CHAIN}/`, "/1480/"))).toBe(false);
    expect(mayReadPath(path.replace(`/${CHAIN}/`, "/014800/"))).toBe(false);
  });

  it("are not objects of a name nobody writes there", () => {
    const { mayReadPath } = accessTo("*");
    const log = logScope("chatgpt", "");
    for (const name of [
      HASH,
      `s-${HASH}0`,
      `s-${HASH.toUpperCase()}`,
      `S-${HASH}`,
      `x-${HASH}`,
      `h-${HASH}`,
      "1",
      "latest",
    ])
      expect(mayReadPath(pathOf(log, name)), name).toBe(false);
    // Streams apart from the log.
    expect(
      mayReadPath(
        pathOf(streamScope("chatgpt", "", "conversations"), `h-${HASH}`),
      ),
    ).toBe(false);
    expect(mayReadPath(pathOf(controlScope("chatgpt", ""), `s-${HASH}`))).toBe(
      false,
    );
    for (const version of ["0", "07", "-1", "1.0", "1e3", "latest", ""])
      expect(mayReadPath(pathOf("instagram.profile", version))).toBe(false);
    expect(mayReadPath(pathOf("instagram.profile", "1".repeat(79)))).toBe(
      false,
    );
  });

  it("have one spelling, and no way out of the owner's folder", () => {
    const { mayReadPath } = accessTo("*");
    const path = segment("chatgpt");
    const file = pathOf("instagram.profile", "7");
    const [scope, name] = path.slice(PREFIX.length).split("/") as [
      string,
      string,
    ];
    for (const bad of [
      "",
      "/",
      PREFIX,
      path.slice(1),
      `/${path}`,
      `https://storage.test${path}`,
      `${path}?x=1`,
      `${path}#x`,
      `${path}/`,
      `${path}/..`,
      `${path}%00`,
      `${path}\n`,
      `${PREFIX}${scope}`,
      `${PREFIX}${scope}//${name}`,
      `${PREFIX}./${scope}/${name}`,
      `${PREFIX}../${OTHER}/${scope}/${name}`,
      `${PREFIX}..%2F${OTHER}/${scope}/${name}`,
      `${PREFIX}x/..%2F${scope}/${name}`,
      `${PREFIX}${scope}%2F${name}`,
      `${PREFIX}${scope}%5C/${name}`,
      `${PREFIX}${scope.replace("~", "%7E")}/${name}`,
      `${PREFIX}${scope.replace("p", "%70")}/${name}`,
      `${PREFIX}%/${name}`,
      file.replace("/7", "/%37"),
      file.replace("/instagram", "/./instagram"),
      `${PREFIX}../7`,
      `${PREFIX}%2E%2E/7`,
      `${PREFIX}${"a".repeat(3000)}/7`,
    ])
      expect(mayReadPath(bad), bad.slice(0, 200)).toBe(false);
    expect(mayReadPath(file)).toBe(true);
  });
});
