# MCP desktop replay

This replays the Maple and Vana Desktop MCP flow against a built Personal
Server. The server is booted offline on a copy of a Desktop server directory:

1. As an MCP client, the replay does OAuth discovery, dynamic client
   registration and an authorization request with PKCE.
2. As Desktop, it lists the owner's scopes, splits them with
   `partitionMcpScopes` and approves ChatGPT, GitHub and Instagram scopes.
   This step uses the Desktop app's own client code, read from a
   unity-surfaces checkout.
3. As the MCP client again, it exchanges the code for a token, connects with
   the MCP SDK client, lists tools and reads every approved scope to the end.

It prints statuses and counts only, never record contents. Exit 0 means pass.

```sh
cp -a ~/.vana/desktop/personal-server/mainnet /path/to/copy/  # sqlite with -wal/-shm
npm run build   # in the checkout under test
PS_CHECKOUT=/path/to/built/personal-server-ts \
PS_ROOT=/path/to/copy/mainnet PS_PORT=18733 \
PS_CHAIN_ID=1480 PS_GATEWAY_URL=https://dp-rpc.vana.org \
DESKTOP_CHECKOUT=/path/to/unity-surfaces \
OWNER_ADDRESS=0x... VANA_MASTER_KEY_SIGNATURE=0x... \
node scripts/mcp-desktop-replay/replay.mjs
```

- The gateway is an in-memory fake. The tunnel is off. The replay refuses
  every request to another host and counts it.
- The only part of the Desktop request path that the replay replaces is the
  Tauri HTTP plugin (`tauri-http-shim.mjs`), which outside Tauri sends the
  same requests with Node's fetch.
- `PS_ROOT` must be a copy. The server rewrites `config.json` and its MCP
  state in the copy.
