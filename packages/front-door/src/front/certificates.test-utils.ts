/** A small certificate authority, made with the openssl command. */

import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

export interface TestAuthority {
  root: string;
  intermediate: string;
  /** Signs a request for `names`, as the authority decides, not the request. */
  issue(request: string, names: string[]): string;
  /** The name a request asks for, as openssl reads it. */
  read(request: string): string;
  close(): void;
}

export function createTestAuthority(): TestAuthority {
  const dir = mkdtempSync(join(tmpdir(), "ca-"));
  const file = (name: string) => join(dir, name);
  const openssl = (...args: string[]) =>
    execFileSync("openssl", args, { stdio: ["ignore", "pipe", "ignore"] });
  const key = (name: string) =>
    openssl(
      ...["ecparam", "-name", "prime256v1", "-genkey", "-noout"],
      ...["-out", file(`${name}.key`)],
    );
  writeFileSync(
    file("empty.cnf"),
    "[req]\ndistinguished_name=dn\n[dn]\n[ca]\nbasicConstraints=critical,CA:TRUE\n",
  );
  let serial = 1;
  const signWith = (by: string, name: string, extensions: string) => {
    writeFileSync(file(`${name}.ext`), extensions);
    openssl(
      ...["x509", "-req", "-sha256", "-days", "90"],
      ...["-in", file(`${name}.csr`), "-out", file(`${name}.pem`)],
      ...["-CA", file(`${by}.pem`), "-CAkey", file(`${by}.key`)],
      ...["-set_serial", String(++serial), "-extfile", file(`${name}.ext`)],
    );
    return readFileSync(file(`${name}.pem`), "utf8");
  };

  key("root");
  openssl(
    ...["req", "-new", "-x509", "-sha256", "-days", "365", "-subj"],
    ...["/CN=Test root", "-config", file("empty.cnf"), "-extensions", "ca"],
    ...["-key", file("root.key"), "-out", file("root.pem")],
  );
  key("middle");
  openssl(
    ...["req", "-new", "-subj", "/CN=Test middle"],
    ...["-config", file("empty.cnf")],
    ...["-key", file("middle.key"), "-out", file("middle.csr")],
  );
  const intermediate = signWith(
    "root",
    "middle",
    "basicConstraints=critical,CA:TRUE\n",
  );
  return {
    root: readFileSync(file("root.pem"), "utf8"),
    intermediate,
    issue(request, names) {
      writeFileSync(file("leaf.csr"), request);
      const san = names.map((name) => `DNS:${name}`).join(",");
      return signWith(
        "middle",
        "leaf",
        `subjectAltName=${san}\nextendedKeyUsage=serverAuth\n`,
      );
    },
    read(request) {
      writeFileSync(file("read.csr"), request);
      return openssl(
        ...["req", "-verify", "-noout", "-text", "-in", file("read.csr")],
      ).toString();
    },
    close: () => rmSync(dir, { recursive: true, force: true }),
  };
}
