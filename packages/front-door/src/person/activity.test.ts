import { expect, it } from "vitest";
import { activityOf } from "./activity.js";

it("reports only valid sources actually read, ignoring unused tool arguments", () => {
  const activity = activityOf({
    message: {
      method: "tools/call",
      params: {
        name: "read_scope",
        arguments: { scopes: ["privatequery.record", "pdpp.spotify.songs"] },
      },
    },
    answer: { result: {} },
    granted: ["*"],
    loads: new Map(),
    read: new Set([
      "pdpp.chatgpt.conversations",
      "bad source.record",
      "pdpp.*",
      "__proto__.invalid",
    ]),
  });
  expect(activity.sources).toEqual(["ChatGPT"]);
});
