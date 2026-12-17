/**
 * `node rounds.mjs CONFIG [ROUNDS] [PCR0]`, as root on a host where nothing
 * else runs. Each round starts two person sandboxes, stops one and kills the
 * other, and looks for anything they left. At the end the whole launcher has
 * to leave nothing either. With PCR0 given, a running sandbox must prove the
 * same one. Prints one JSON object; the exit code is 1 if a check failed.
 */

import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { existsSync } from "node:fs";
import { connect } from "node:net";
import { setTimeout as sleep } from "node:timers/promises";
import type { Slot } from "../contracts/host.js";
import { readConfig } from "./config.js";
import { createControlServer } from "./control.js";
import { createLauncher } from "./launcher.js";
import { findPcr0 } from "./proof.js";
import type { LogEvent } from "./log.js";
import {
  CONTROL_PORT,
  FRONT_PLACE,
  gatewayAddress,
  HANDOFF_PORT,
} from "./network.js";
import { CommandFailed, createSandboxMemory, linux } from "./system.js";

/** Frame types of keeper/PROTOCOL.md: the offer, and the answer with a proof. */
const A2 = 11;
const D2 = 12;
const DRAIN_MS = 20_000;
/** The stand-in front door notices a dead person within its keep-alive. */
const RESET_MS = 5_000;
/** The pool is counted in pages of 2 MiB. */
const POOL_SLACK_MIB = 4;

export async function lines(
  command: string,
  args: string[],
): Promise<string[]> {
  const text = await linux.run(command, args).catch((error: unknown) => {
    if (
      command === "pgrep" &&
      error instanceof CommandFailed &&
      error.status === 1 &&
      !error.stderr.trim()
    )
      return "";
    throw error;
  });
  return text.split("\n").filter((line) => line.trim() !== "");
}

const baseline = (logs: LogEvent[]) =>
  logs.find((e) => e.event === "opened")?.poolFreeMib;

export function poolStable(logs: LogEvent[], after: number, rounds: number[]) {
  return (
    Math.abs(after - (baseline(logs) ?? NaN)) <= POOL_SLACK_MIB &&
    Math.abs(rounds[0]! - rounds.at(-1)!) <= POOL_SLACK_MIB
  );
}

export function completed(
  requested: number,
  ran: number,
  logs: readonly { event: string; role?: string; acknowledged?: boolean }[],
) {
  const events = logs
    .filter((e) => e.event !== "ready" || e.role === "front")
    .filter((e) => e.event !== "drained" || e.acknowledged === true)
    .map((e) => e.event);
  const ready = events.indexOf("ready"),
    drain = events.indexOf("drain"),
    end = events.indexOf("drained");
  return (
    requested > 0 &&
    Number.isSafeInteger(requested) &&
    requested === ran &&
    ready >= 0 &&
    ready < drain &&
    drain < end &&
    end < events.indexOf("closed")
  );
}

export async function main(
  [configPath, rounds = "50", pcr0]: string[],
  checking: (name: string) => void,
) {
  if (!configPath) throw new Error("usage: rounds.mjs CONFIG [ROUNDS] [PCR0]");
  if (
    !/^[1-9][0-9]{0,4}$/.test(rounds) ||
    (pcr0 !== undefined && !/^[0-9a-f]{96}$/.test(pcr0))
  )
    throw new Error("invalid arguments");
  checking("configuration");
  const config = await readConfig(configPath);
  const memory = createSandboxMemory(linux);
  const problems: string[] = [];
  const check = (ok: boolean, what: string) => void (ok || problems.push(what));

  const sandboxes = () =>
    lines("pgrep", ["-f", "--", `--config-file ${config.runDir}/`]);
  const guestLines = async (command: string, args: string[]) =>
    (await lines(command, args)).filter((line) => /\b10\.9\./.test(line));
  const look = async () => ({
    processes: (await sandboxes()).length,
    devices: (await lines("ip", ["-oneline", "link", "show"])).map(
      (line) => line.split(": ")[1],
    ),
    rules: await lines("nft", ["list", "ruleset"]),
    connections: (await guestLines("conntrack", ["-L"])).length,
    neighbours: (await guestLines("ip", ["neigh", "show"])).length,
    files: existsSync(config.runDir),
  });

  checking("initial inspection");
  await memory.reclaim();
  const before = { ...(await look()), poolFreeMib: await memory.freeMib() };

  const logs: LogEvent[] = [];
  const launcher = createLauncher(config, {
    system: linux,
    log: (event) => {
      logs.push(event);
      if (event.event === "launch-failed") console.error(event);
    },
  });
  const control = createControlServer(launcher, (e) => void logs.push(e));
  launcher.onFrontGone(() => control.dropConnections());
  /** What the stand-in front door reported, see image/stand-ins/app. */
  const reported = (name: "requests" | "sandbox_deaths") =>
    logs.reduce(
      (sum, e) => sum + (e.event === "metrics" ? (e.values[name] ?? 0) : 0),
      0,
    );
  const until = async (what: string, ok: () => boolean, ms = RESET_MS) => {
    const end = Date.now() + ms;
    while (!ok() && Date.now() < end) await sleep(20);
    check(ok(), what);
  };

  const poolAfterRound: number[] = [];
  let measured: string | undefined;
  try {
    checking("front startup");
    await launcher.open(async () => {
      await control.listen(CONTROL_PORT, gatewayAddress(FRONT_PLACE));
    });
    await until(
      "the front door did not start",
      () => logs.some((e) => e.event === "ready" && e.role === "front"),
      config.startTimeoutMs,
    );
    // It listens to events before the first sandbox starts.
    await sleep(2_000);
    const idle = (await look()).rules;

    for (let round = 1; round <= Number(rounds); round++) {
      const at = `round ${round}: `;
      checking(at + "launch");
      const started = await Promise.allSettled([
        launcher.start(),
        launcher.start(),
      ]);
      const slots = started.flatMap((r) =>
        r.status === "fulfilled" ? [r.value] : [],
      );
      check(slots.length === 2, `${at}${slots.length} of 2 started`);
      if (slots.length < 2) break;
      await until(
        `${at}the front door did not reach both`,
        () => reported("requests") === 2 * round,
      );
      checking(at + "PCR0 proof");
      if (pcr0) measured ??= await readPcr0(slots[0]!);

      checking(at + "stop and crash");
      await Promise.all([
        launcher.stop(slots[0]!.slotId),
        crash(slots[1]!, config.runDir),
      ]);
      await until(`${at}a sandbox stayed`, () =>
        slots.every((slot) =>
          logs.some((e) => e.event === "dead" && e.slotId === slot.slotId),
        ),
      );
      await until(
        `${at}the front door's connections were not reset`,
        () => reported("sandbox_deaths") === 2 * round,
      );
      checking(at + "inspection");
      const now = await look();
      check(now.processes === 1, `${at}${now.processes} processes`);
      check(now.rules.join() === idle.join(), `${at}the rules changed`);
      for (const { address } of slots) {
        for (const [command, args] of [
          ["conntrack", ["-L"]],
          ["ip", ["neigh", "show", "nud", "reachable"]],
        ] as const) {
          const left = (await lines(command, [...args])).filter((line) =>
            line.includes(`${address} `),
          );
          check(left.length === 0, `${at}${command} still has ${address}`);
        }
      }
      poolAfterRound.push(await memory.freeMib());
    }
    if (pcr0)
      check(measured === pcr0, "the machine's PCR0 is not the build's PCR0");

    checking("drain");
    const drainedAt = Date.now();
    await launcher.drain(DRAIN_MS);
    check(
      Date.now() - drainedAt < DRAIN_MS - 1_000,
      "the front door did not end by itself when told to",
    );
  } finally {
    await launcher.close();
    await control.close();
  }

  await memory.reclaim();
  checking("final inspection");
  const after = { ...(await look()), poolFreeMib: await memory.freeMib() };
  for (const key of [
    "processes",
    "devices",
    "rules",
    "connections",
    "neighbours",
    "files",
  ] as const) {
    check(
      JSON.stringify(after[key]) === JSON.stringify(before[key]),
      `left behind: ${key}`,
    );
  }
  check(
    poolStable(logs, after.poolFreeMib, poolAfterRound),
    "left behind: sandbox memory",
  );

  const lifecycle = completed(Number(rounds), poolAfterRound.length, logs);
  check(lifecycle, "incomplete rounds or missing front readiness and drain");
  const starts = logs
    .flatMap((e) => (e.event === "ready" && e.role === "user" ? [e.ms] : []))
    .sort((a, b) => a - b);
  const result = {
    ok: problems.length === 0,
    problems,
    rounds: poolAfterRound.length,
    lifecycle,
    startMs: {
      median: starts[Math.floor(starts.length / 2)],
      p95: starts[Math.ceil(starts.length * 0.95) - 1],
      most: starts.at(-1),
    },
    pcr0: { machine: measured, build: pcr0 },
    poolFreeMib: {
      before: before.poolFreeMib,
      opened: baseline(logs),
      firstRound: poolAfterRound[0],
      lastRound: poolAfterRound.at(-1),
      after: after.poolFreeMib,
    },
  };
  console.log(JSON.stringify(result, null, 2));
  process.exitCode = result.ok ? 0 : 1;
}

/** Ends the process from outside, as a crash does. */
async function crash(slot: Slot, runDir: string) {
  const place = slot.address.split(".")[2];
  const pids = await lines("pgrep", [
    "-f",
    "--",
    `--config-file ${runDir}/${place}/`,
  ]);
  if (pids.length !== 1 || !/^\d+$/.test(pids[0]!))
    throw new Error("ambiguous sandbox process");
  process.kill(Number(pids[0]), "SIGKILL");
}

/** Ask the experimental keeper to attest a fresh challenge. */
async function readPcr0(slot: Slot): Promise<string> {
  const socket = connect({ host: slot.address, port: HANDOFF_PORT });
  socket.setTimeout(10_000, () => socket.destroy(new Error("timeout")));
  await once(socket, "connect");
  const hello = randomBytes(32);
  const head = Buffer.alloc(5);
  head.writeUInt32BE(hello.length + 1);
  head.writeUInt8(A2, 4);
  socket.write(Buffer.concat([head, Buffer.from(hello)]));

  let frame = Buffer.alloc(0);
  for await (const chunk of socket) {
    frame = Buffer.concat([frame, chunk as Buffer]);
    if (frame.length > 16388) throw new Error("oversized proof");
    if (frame.length >= 4 && frame.length >= 4 + frame.readUInt32BE(0)) break;
  }
  if (frame[4] !== D2) throw new Error(`answer type ${frame[4]}`);
  if (frame.length !== 4 + frame.readUInt32BE(0))
    throw new Error("truncated proof");
  return findPcr0(frame.subarray(37), hello);
}
