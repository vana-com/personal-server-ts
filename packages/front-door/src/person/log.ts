/**
 * The only output of the person program. Its console goes to the host, which is
 * not trusted, so a line holds a name from this list and numbers, and nothing
 * else can be printed.
 */
import { writeSync } from "node:fs";

// The keeper passes one nonblocking vsock descriptor to the guest program.
// Send only explicitly formatted events. Never redirect arbitrary library
// output or stacks to the host. Local runs keep writing events to stdout.
export function writeGuestEvent(line: string) {
  try {
    writeSync(Number(process.env.GUEST_EVENT_FD ?? 1), line);
  } catch {
    // A full or disconnected log channel may lose events.
  }
}

export type LogEvent =
  /** All code is loaded; `ms` since the process started. */
  | "ready"
  | "assigned"
  | "refused"
  /** One request was answered, with its HTTP status. */
  | "request"
  | "request-cancelled"
  /** A signing callback failed. */
  | "callback-failed"
  | "session-ended"
  /** Warnings of the code that reads, as a count. What they say is dropped. */
  | "warnings"
  | `uncaught-${ErrorName}`;

export type LogNumbers = Partial<
  Record<"ms" | "status" | "count" | "rssMb", number>
>;
export type Log = (event: LogEvent, numbers?: LogNumbers) => void;

const ERROR_NAMES = [
  "AbortError",
  "AggregateError",
  "EvalError",
  "Error",
  "RangeError",
  "ReferenceError",
  "SyntaxError",
  "TimeoutError",
  "TypeError",
] as const;
type ErrorName = (typeof ERROR_NAMES)[number];

/** A name this list has not is a plain `Error`: a name may be made of data. */
export function errorName(error: unknown): ErrorName {
  try {
    const name = (error as { name?: unknown } | null)?.name;
    return ERROR_NAMES.find((known) => known === name) ?? "Error";
  } catch {
    return "Error";
  }
}

export function createLog(write: (line: string) => void): Log {
  return (event, numbers = {}) => {
    const kept = Object.entries(numbers).filter(([, value]) =>
      Number.isFinite(value),
    );
    write(
      JSON.stringify({ time: Date.now(), event, ...Object.fromEntries(kept) }),
    );
  };
}

/**
 * Takes over the output of this process: what anything else writes to the
 * console, to stdout or stderr, or as a Node warning is dropped, and an uncaught
 * error ends the process with its name.
 */
export function takeOverOutput(): Log {
  const log = createLog((line) => writeGuestEvent(line + "\n"));
  const drop = () => undefined;
  for (const [name, value] of Object.entries(console))
    if (typeof value === "function")
      (console as unknown as Record<string, unknown>)[name] = drop;
  for (const stream of [process.stdout, process.stderr])
    stream.write = ((...args: unknown[]) => {
      const done = args.find((arg) => typeof arg === "function");
      if (done) queueMicrotask(done as () => void);
      return true;
    }) as typeof stream.write;
  const end = (error: unknown) => {
    log(`uncaught-${errorName(error)}`);
    process.exit(1);
  };
  process.on("uncaughtException", end);
  process.on("unhandledRejection", end);
  return log;
}

type LogMethod = (details?: unknown, message?: string) => void;
/** Any level the shared code may call. Only how often it warned is kept. */
export interface CountingLogger {
  readonly trace: LogMethod;
  readonly debug: LogMethod;
  readonly info: LogMethod;
  readonly warn: LogMethod;
  readonly error: LogMethod;
  readonly fatal: LogMethod;
  /** The warnings since the last call. */
  taken(): number;
}

export function createCountingLogger(): CountingLogger {
  let warnings = 0;
  const drop = () => undefined;
  const count = () => void warnings++;
  return {
    trace: drop,
    debug: drop,
    info: drop,
    warn: count,
    error: count,
    fatal: count,
    taken() {
      const taken = warnings;
      warnings = 0;
      return taken;
    },
  };
}
