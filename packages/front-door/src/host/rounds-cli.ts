import { main } from "./rounds.js";

let check = "arguments";
await main(process.argv.slice(2), (name) => {
  check = name;
}).catch((error: unknown) => {
  // JSON parse errors can quote the input. Never print stacks or subprocess output.
  const message =
    error instanceof SyntaxError
      ? "invalid JSON"
      : error instanceof Error
        ? error.message.split("\n")[0]!.slice(0, 160)
        : "unknown error";
  console.error(`${check}: ${message}`);
  process.exitCode = 1;
});
