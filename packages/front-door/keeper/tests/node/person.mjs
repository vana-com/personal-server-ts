// The person sandbox's Node: HTTP/2 server on `requests`, client on `callbacks`.
import http2 from "node:http2";
import net from "node:net";
import { connectKeeper } from "./keeper-client.mjs";

const keeper = connectKeeper();
const { session, secret } = await keeper.call("assignment");

const callbacks = http2.connect("http://front", {
  createConnection: () => net.connect(session.callbacksSocket),
});
callbacks.on("error", () => {});

let cancelled = 0;
const server = http2.createServer(async (request, response) => {
  if (request.url === "/handoff") {
    response.end(JSON.stringify(secret));
  } else if (request.url === "/echo") {
    request.pipe(response);
  } else if (request.url === "/callback") {
    callbacks.request({ ":path": "/read/7" }).pipe(response);
  } else if (request.url === "/endless") {
    const timer = setInterval(() => response.write("x".repeat(1000)), 1);
    response.on("close", () => {
      clearInterval(timer);
      cancelled += 1;
    });
  } else {
    response.end(String(cancelled));
  }
});
server.emit("connection", net.connect(session.requestsSocket));
await keeper.call("ready", { sessionId: session.sessionId });
