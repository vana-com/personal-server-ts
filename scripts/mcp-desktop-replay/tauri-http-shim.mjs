// Stands in for `@tauri-apps/plugin-http` when the Desktop client code runs
// outside the Tauri runtime: the same request goes out over Node's fetch.
// This transport is the only part of the Desktop request path replaced.
export const fetch = (input, init) => globalThis.fetch(input, init);
