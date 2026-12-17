import { main } from "./rounds.js";
await main(process.argv.slice(2)).catch(() => {
  console.error("rounds failed");
  process.exitCode = 1;
});
