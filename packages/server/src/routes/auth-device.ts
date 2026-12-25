/**
 * Login Flow v2 — Nextcloud-style device login for self-hosted CLI authentication.
 *
 * POST /auth/device         — Initiate a login session
 * GET  /auth/device/poll    — Poll for completion (token= query param)
 * GET  /auth/device/approve — HTML approval page (session= query param)
 * POST /auth/device/approve — Approve the session (session= query param)
 */

// Load the Hono ContextVariableMap augmentation (auth/authMechanism/etc.) so
// c.get("authMechanism") is typed in this route's compilation.
import "../hono-context.js";
import { randomBytes } from "node:crypto";
import { Hono, type Context } from "hono";
import type { Logger } from "pino";
import {
  verifyWeb3Signed,
  type VerifiedAuth,
} from "@opendatalabs/vana-sdk/node";
import {
  approveDeviceSessionContract,
  createMemoryDeviceSessionStore,
  DEVICE_POLL_INTERVAL_MS,
  DEVICE_SESSION_TTL_MS,
  initiateDeviceSessionContract,
  pollDeviceSessionContract,
  provisionDeviceTokenContract,
  revokeDeviceTokenContract,
  type DeviceSessionStore,
} from "@opendatalabs/personal-server-ts-core/contracts";
import {
  NotOwnerError,
  ProtocolError,
} from "@opendatalabs/personal-server-ts-core/errors";
import type { TokenStore } from "../token-store.js";
import {
  createWeb3AuthMiddleware,
  mapSdkAuthError,
} from "../middleware/web3-auth.js";
import { createOwnerCheckMiddleware } from "../middleware/owner-check.js";
import { createBodyLimit, DEFAULT_MAX_SIZE } from "../middleware/body-limit.js";
import {
  arrivedOnLoopbackListener,
  isLoopbackIp,
  isSameOriginLoopbackRequest,
} from "../middleware/local-listener.js";
import { escapeHtml, renderAccountPage } from "../ui/account-page.js";

export interface LoginV2Deps {
  logger: Logger;
  serverOrigin: string | (() => string);
  localApprovalOrigin?: string | (() => string | undefined);
  /**
   * Port of the loopback approval listener (see `index.ts`). The
   * signature-free approval shortcut is honored only on connections that
   * this listener accepted; `undefined` disables the shortcut.
   */
  localApprovalPort?: number;
  /** Main server port; a collision with `localApprovalPort` disables the shortcut. */
  serverPort?: number;
  serverOwner?: `0x${string}`;
  tokenStore: TokenStore;
  devToken?: string;
  accessToken?: string;
  allowInteractiveLogin?: boolean;
  getRemoteAddress?: (c: Context) => string | undefined;
}

type InspectableDeviceSessionStore = DeviceSessionStore & {
  clear(): void;
  readonly size: number;
  has(sessionId: string): boolean;
};

function createInspectableDeviceSessionStore(): InspectableDeviceSessionStore {
  const store = createMemoryDeviceSessionStore();
  const sessionIds = new Set<string>();
  return {
    create(input) {
      const session = store.create(input);
      sessionIds.add(session.sessionId);
      return session;
    },
    get(sessionId) {
      return store.get(sessionId);
    },
    findByPollToken(pollToken) {
      return store.findByPollToken(pollToken);
    },
    delete(sessionId) {
      store.delete(sessionId);
      sessionIds.delete(sessionId);
    },
    purgeExpired(now) {
      store.purgeExpired(now);
      for (const sessionId of Array.from(sessionIds)) {
        if (!store.get(sessionId)) sessionIds.delete(sessionId);
      }
    },
    clear() {
      for (const sessionId of Array.from(sessionIds)) {
        store.delete(sessionId);
      }
      sessionIds.clear();
    },
    get size() {
      return sessionIds.size;
    },
    has(sessionId: string) {
      return store.get(sessionId) !== undefined;
    },
  };
}

/** In-memory session store (short-lived device authorization state). */
const sessions = createInspectableDeviceSessionStore();

function getRequestOrigin(c: Context): string {
  return new URL(c.req.url).origin;
}

function getRequestPath(c: Context): string {
  return new URL(c.req.url).pathname;
}

function resolveOrigin(
  origin: string | (() => string | undefined) | undefined,
): string | undefined {
  return typeof origin === "function" ? origin() : origin;
}

function getSocketRemoteAddress(c: Context): string | undefined {
  // Access Node.js socket via Hono's env bindings when running on the real server.
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  return (c.env as any)?.incoming?.socket?.remoteAddress;
}

/**
 * The request comes from this machine and not from another site open in the
 * user's browser: a loopback TCP peer (never X-Forwarded-For / X-Real-IP,
 * which are trivially spoofable), a loopback Host (DNS rebinding), and no
 * foreign `Origin` / cross-site `Sec-Fetch-Site`. The tunnel client also
 * connects from loopback but keeps the public Host, so tunneled requests
 * never qualify.
 */
function isLocalRequest(c: Context, deps: LoginV2Deps): boolean {
  const remoteAddr = deps.getRemoteAddress?.(c) ?? getSocketRemoteAddress(c);
  return isLoopbackIp(remoteAddr) && isSameOriginLoopbackRequest(c);
}

/**
 * The request is on the loopback approval channel: the TCP connection was
 * accepted by the loopback approval listener (socket port + loopback local
 * address, the same check that gates the dev UI), and it addressed that
 * listener by its own origin. `Host` alone proves nothing — a request to the
 * main port can carry `Host: 127.0.0.1:<approvalPort>`. Fails closed when the
 * socket is unavailable.
 */
function usesLocalApprovalChannel(c: Context, deps: LoginV2Deps): boolean {
  const localApprovalOrigin = resolveOrigin(deps.localApprovalOrigin);
  if (!localApprovalOrigin) {
    return false;
  }

  return (
    arrivedOnLoopbackListener(c, {
      localApprovalPort: deps.localApprovalPort,
      serverPort: deps.serverPort,
    }) && getRequestOrigin(c) === localApprovalOrigin
  );
}

/**
 * Approval pages must never render inside another site's frame (clickjacking
 * the Approve button).
 */
function noFrameHtml(
  c: Context,
  html: string,
  status: 200 | 400 | 404 = 200,
): Response {
  c.header("Content-Security-Policy", "frame-ancestors 'none'");
  c.header("X-Frame-Options", "DENY");
  return c.html(html, status);
}

async function verifyRemoteOwnerApproval(
  c: Context,
  serverOwner: `0x${string}` | undefined,
): Promise<VerifiedAuth | Response> {
  if (!serverOwner) {
    return c.json(
      {
        error: {
          code: 500,
          errorCode: "SERVER_NOT_CONFIGURED",
          message:
            "Server owner address not configured. Set VANA_MASTER_KEY_SIGNATURE environment variable.",
        },
      },
      500,
    );
  }

  const authHeader = c.req.header("authorization");
  if (!authHeader) {
    return c.json(
      {
        error: {
          code: 403,
          message:
            "Remote approval requires owner wallet authentication. " +
            "Connect the server owner wallet and try again.",
        },
      },
      403,
    );
  }

  try {
    const auth = await verifyWeb3Signed({
      headerValue: authHeader,
      expectedOrigin: getRequestOrigin(c),
      expectedMethod: c.req.method,
      expectedPath: getRequestPath(c),
      bodyBytes:
        c.req.method === "GET" || c.req.method === "HEAD"
          ? undefined
          : new Uint8Array(await c.req.raw.clone().arrayBuffer()),
    });

    if (auth.signer.toLowerCase() !== serverOwner.toLowerCase()) {
      const err = new NotOwnerError({
        signer: auth.signer,
        expected: serverOwner,
      });
      return c.json(err.toJSON(), 401);
    }

    return auth;
  } catch (err) {
    const authError = mapSdkAuthError(err);
    if (authError) return c.json(authError.toJSON(), authError.code as 401);
    if (err instanceof ProtocolError) {
      return c.json(err.toJSON(), err.code as 401 | 403);
    }
    throw err;
  }
}

export function authDeviceRoutes(deps: LoginV2Deps): Hono {
  const app = new Hono();
  const allowInteractiveLogin = deps.allowInteractiveLogin !== false;
  const web3Auth = createWeb3AuthMiddleware({
    serverOrigin: deps.serverOrigin,
    devToken: deps.devToken,
    accessToken: deps.accessToken,
    tokenStore: deps.tokenStore,
    serverOwner: deps.serverOwner,
  });
  const ownerCheck = createOwnerCheckMiddleware(deps.serverOwner);
  app.use("/approve", createBodyLimit(DEFAULT_MAX_SIZE));
  app.use("/token", createBodyLimit(DEFAULT_MAX_SIZE));

  if (allowInteractiveLogin) {
    // POST /  — Initiate login flow (no auth required)
    app.post("/", (c) => {
      const sessionId = randomBytes(32).toString("hex");
      const pollToken = randomBytes(32).toString("hex");
      const requestOrigin = getRequestOrigin(c);
      const localApprovalOrigin = resolveOrigin(deps.localApprovalOrigin);
      // Bind the session to where it was started: only a login initiated
      // locally (the CLI on this machine) may later be approved through the
      // signature-free loopback channel. Anything else, e.g. via the public
      // tunnel URL, needs the owner wallet.
      //
      // Caveat: "local" is judged from the loopback peer plus a loopback
      // Host. A reverse proxy on this machine that rewrites Host to
      // localhost would make remote sessions look local here. Such a session
      // still needs the owner to click Approve on the loopback approval
      // listener, which only this machine can reach.
      const localApprovalAllowed =
        localApprovalOrigin !== undefined && isLocalRequest(c, deps);
      const result = initiateDeviceSessionContract({
        sessionStore: sessions,
        serverOwner: deps.serverOwner,
        requestOrigin,
        approvalOrigin:
          (localApprovalAllowed && localApprovalOrigin) || requestOrigin,
        localApprovalAllowed,
        sessionId,
        pollToken,
        now: Date.now(),
      });

      deps.logger.info(
        { sessionId, localApprovalAllowed },
        "Login flow initiated",
      );
      return c.json(result.body, result.status as 200 | 500);
    });

    // GET /poll  — Poll for completion
    app.get("/poll", (c) => {
      const result = pollDeviceSessionContract({
        sessionStore: sessions,
        pollToken: c.req.query("token") ?? null,
        serverOwner: deps.serverOwner,
        now: Date.now(),
      });
      if (result.status === 200) {
        const body = result.body as { server?: string };
        deps.logger.info(
          { server: body.server },
          "Login flow completed — token delivered",
        );
      }
      return c.json(result.body, result.status as 200 | 400 | 404 | 429 | 500);
    });

    // GET /approve  — HTML approval page
    app.get("/approve", (c) => {
      sessions.purgeExpired(Date.now());

      const sessionId = c.req.query("session");
      if (!sessionId) {
        return noFrameHtml(c, errorPage("Missing session parameter"), 400);
      }

      const session = sessions.get(sessionId);
      if (!session) {
        return noFrameHtml(c, errorPage("Session expired or invalid"), 404);
      }

      if (session.status === "approved") {
        return noFrameHtml(c, successPage());
      }

      const localApprovalShortcutEnabled =
        session.localApprovalAllowed === true &&
        usesLocalApprovalChannel(c, deps);

      return noFrameHtml(
        c,
        approvePage(
          session.requestedServerOrigin,
          // Anyone can start a sign-in and open this page, so only a browser
          // on this machine is told whose server it is.
          localApprovalShortcutEnabled ? deps.serverOwner : undefined,
          sessionId,
          localApprovalShortcutEnabled,
        ),
      );
    });

    // POST /approve  — Approve the session
    app.post("/approve", async (c) => {
      sessions.purgeExpired(Date.now());

      const sessionId = c.req.query("session");
      if (!sessionId) {
        return c.json(
          { error: { code: 400, message: "Missing session parameter" } },
          400,
        );
      }

      const session = sessions.get(sessionId);
      if (!session) {
        return c.json(
          { error: { code: 404, message: "Session expired or invalid" } },
          404,
        );
      }

      if (session.status === "approved") {
        return c.json({ status: "already_approved" });
      }

      // v1: localhost auto-approve — user is physically at the server.
      // Only for sessions initiated locally, on the loopback channel, from
      // the approval page itself (not another site in the same browser).
      // Anything else falls through to the owner-wallet check.
      const remoteAddr =
        deps.getRemoteAddress?.(c) ?? getSocketRemoteAddress(c);
      const allowLocalShortcut =
        session.localApprovalAllowed === true &&
        usesLocalApprovalChannel(c, deps) &&
        isLocalRequest(c, deps);

      if (!allowLocalShortcut) {
        const approvalAuth = await verifyRemoteOwnerApproval(
          c,
          deps.serverOwner,
        );
        if (approvalAuth instanceof Response) {
          deps.logger.warn(
            { remoteAddr, sessionId, origin: c.req.header("origin") },
            "Remote approval rejected",
          );
          return approvalAuth;
        }

        deps.logger.info(
          { remoteAddr, sessionId, signer: approvalAuth.signer },
          "Remote approval authenticated with owner wallet",
        );
      }

      const accessToken = `vana_ps_${randomBytes(32).toString("hex")}`;
      const result = await approveDeviceSessionContract({
        sessionStore: sessions,
        tokenStore: deps.tokenStore,
        sessionId,
        serverOwner: deps.serverOwner,
        accessToken,
        now: Date.now(),
      });

      deps.logger.info({ sessionId }, "Login flow approved — token generated");
      return c.json(result.body, result.status as 200 | 400 | 404 | 500);
    });
  }

  // POST /token — add a CLI token to the store (control-plane authenticated)
  app.post("/token", web3Auth, ownerCheck, async (c) => {
    if (c.get("authMechanism") !== "control-plane-token") {
      return c.json(
        {
          error: {
            code: 403,
            message:
              "Only control-plane tokens can provision Personal Server session tokens",
          },
        },
        403,
      );
    }

    let body: unknown;
    try {
      body = await c.req.json();
    } catch {
      return c.json(
        { error: { code: 400, message: "Request body must be valid JSON" } },
        400,
      );
    }

    const result = await provisionDeviceTokenContract({
      tokenStore: deps.tokenStore,
      body,
      now: Date.now(),
    });
    if (result.status !== 201) {
      return c.json(result.body, result.status as 400);
    }
    deps.logger.info("CLI token added via POST /token");
    return c.json(result.body, 201);
  });

  // ── Token revocation ──────────────────────────────────────────────
  // Called by `vana logout` to invalidate the token server-side.

  app.delete("/token", async (c) => {
    const authHeader = c.req.header("authorization");
    const result = await revokeDeviceTokenContract({
      tokenStore: deps.tokenStore,
      bearerToken: authHeader?.startsWith("Bearer ")
        ? authHeader.slice(7)
        : null,
    });
    if (result.status !== 200) {
      return c.json(result.body, result.status as 401);
    }
    deps.logger.info("Token revoked via DELETE /token");
    return c.json(result.body);
  });

  return app;
}

// ── HTML pages ──────────────────────────────────────────────────────
// Presentation lives in ../ui/account-page.ts so every page the Personal
// Server shows a person shares Vana Account's look.

const PAGE_ACCENT = "Personal Server";

function approvePage(
  origin: string,
  owner: string | undefined,
  sessionId: string,
  localApprovalShortcutEnabled: boolean,
): string {
  return renderAccountPage({
    title: "Authorize CLI — Personal Server",
    headingAccent: PAGE_ACCENT,
    heading: "Authorize CLI",
    description:
      "A CLI tool is requesting access to your Personal Server. Only approve if you started this sign-in yourself.",
    bodyHtml: `
        <dl class="unity-details">
          <dt>Server</dt>
          <dd>${escapeHtml(origin)}</dd>${
            owner === undefined
              ? ""
              : `
          <dt>Owner</dt>
          <dd class="unity-mono">${escapeHtml(owner)}</dd>`
          }
        </dl>
        <p class="unity-status" id="hint"></p>
        <p class="unity-status" id="status" role="status" aria-live="polite"></p>
        <div class="unity-actions">
          <button class="unity-button" id="approveBtn" type="button" onclick="approve()">Approve</button>
        </div>`,
    script: `
    const SESSION_ID = ${JSON.stringify(sessionId)};
    const LOCAL_APPROVAL_SHORTCUT_ENABLED = ${JSON.stringify(localApprovalShortcutEnabled)};
    const EMPTY_BODY_SHA256 =
      "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    function base64urlEncodeUtf8(input) {
      const bytes = new TextEncoder().encode(input);
      let binary = "";
      for (const byte of bytes) binary += String.fromCharCode(byte);
      return btoa(binary).replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=+$/, "");
    }

    function utf8ToHex(input) {
      const bytes = new TextEncoder().encode(input);
      return (
        "0x" +
        Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("")
      );
    }

    async function signPersonalMessage(message, address) {
      const hexMessage = utf8ToHex(message);
      try {
        return await window.ethereum.request({
          method: "personal_sign",
          params: [hexMessage, address],
        });
      } catch (err) {
        return window.ethereum.request({
          method: "personal_sign",
          params: [address, hexMessage],
        });
      }
    }

    async function buildRemoteApprovalHeader() {
      if (!window.ethereum) {
        throw new Error("No wallet found in this browser. Open this page in a wallet-enabled browser.");
      }

      const accounts = await window.ethereum.request({
        method: "eth_requestAccounts",
      });
      const signer = accounts && accounts[0];
      if (!signer) {
        throw new Error("No wallet account available.");
      }

      const now = Math.floor(Date.now() / 1000);
      const payload = {
        aud: window.location.origin,
        bodyHash: EMPTY_BODY_SHA256,
        exp: now + 300,
        iat: now,
        method: "POST",
        uri: window.location.pathname,
      };
      const orderedPayload = {};
      for (const key of Object.keys(payload).sort()) {
        orderedPayload[key] = payload[key];
      }
      const payloadBase64 = base64urlEncodeUtf8(JSON.stringify(orderedPayload));
      const signature = await signPersonalMessage(payloadBase64, signer);
      return "Web3Signed " + payloadBase64 + "." + signature;
    }

    const remoteApproval = !LOCAL_APPROVAL_SHORTCUT_ENABLED;
    const btn = document.getElementById("approveBtn");
    const status = document.getElementById("status");
    const hint = document.getElementById("hint");

    if (remoteApproval) {
      btn.textContent = "Connect wallet and approve";
      hint.textContent =
        "Remote approvals require a signature from the Personal Server owner wallet.";
    } else {
      hint.textContent =
        "This browser is on the same machine as the Personal Server, so approval stays local.";
    }

    function showStatus(message, isError) {
      status.textContent = message;
      status.className = isError ? "unity-error" : "unity-status";
    }

    function showAuthorized() {
      document.getElementById("page-heading").innerHTML =
        '<span class="unity-header-title-accent">${PAGE_ACCENT}</span><br>Device authorized!';
      document.getElementById("page-description").textContent =
        "You can close this tab and return to the CLI.";
      document.querySelector(".unity-content").remove();
      document.querySelector(".unity-panel").classList.add("unity-panel--slim");
      document.title = "Authorized — Personal Server";
    }

    async function approve() {
      btn.disabled = true;
      btn.textContent = remoteApproval ? 'Signing...' : 'Authorizing...';
      showStatus("", false);
      try {
        const headers = {};
        if (remoteApproval) {
          headers["Authorization"] = await buildRemoteApprovalHeader();
          btn.textContent = 'Authorizing...';
        }

        const res = await fetch('/auth/device/approve?session=' + encodeURIComponent(SESSION_ID), {
          method: 'POST',
          headers,
        });
        if (res.ok) {
          showAuthorized();
        } else {
          const data = await res.json();
          const message = data.error?.errorCode === 'NOT_OWNER'
            ? 'Connected wallet does not match the Personal Server owner.'
            : data.error?.message;
          showStatus(message || 'Authorization failed', true);
          btn.disabled = false;
          btn.textContent = 'Approve';
        }
      } catch (err) {
        showStatus('Network error — please try again', true);
        btn.disabled = false;
        btn.textContent = 'Approve';
      }
    }
  `,
  });
}

function successPage(): string {
  return renderAccountPage({
    title: "Authorized — Personal Server",
    headingAccent: PAGE_ACCENT,
    heading: "Device authorized!",
    description: "You can close this tab and return to the CLI.",
    slim: true,
  });
}

function errorPage(message: string): string {
  return renderAccountPage({
    title: "Error — Personal Server",
    headingAccent: PAGE_ACCENT,
    heading: "Error",
    description: message,
    bodyHtml: `
        <p class="unity-status">Start the sign-in again from your terminal to get a new link.</p>`,
    slim: true,
  });
}

// Export for testing
export {
  sessions,
  DEVICE_SESSION_TTL_MS as SESSION_TTL_MS,
  DEVICE_POLL_INTERVAL_MS as POLL_INTERVAL_MS,
};

/**
 * Read-only adapter exposing the device-flow session map to the standard
 * RFC 8628 token endpoint (`POST /oauth/token` with
 * `grant_type=urn:ietf:params:oauth:grant-type:device_code`). The
 * `pollToken` issued at `POST /auth/device` is the OAuth2 `device_code`.
 */
export function createDeviceSessionLookup() {
  return {
    findByDeviceCode(deviceCode: string) {
      sessions.purgeExpired(Date.now());
      const session = sessions.findByPollToken(deviceCode);
      if (!session) return null;
      return {
        status: session.status,
        accessToken: session.accessToken,
        accessTokenExpiresAt: session.accessTokenExpiresAt,
        sessionId: session.sessionId,
      };
    },
    consume(sessionId: string) {
      sessions.delete(sessionId);
    },
  };
}
