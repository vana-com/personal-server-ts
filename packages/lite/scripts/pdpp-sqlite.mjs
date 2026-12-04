import initialize from "sql.js/dist/sql-wasm-browser.js";
import wasmBinary from "sql.js/dist/sql-wasm-browser.wasm";

let sqlite;

export async function openDatabase(snapshot) {
  sqlite ??= initialize({ wasmBinary });
  const { Database } = await sqlite;
  return new Database(snapshot);
}
