import { expect, it } from "vitest";
import { createRecordingSystem } from "./launcher.test-utils.js";
import { createNetwork, firewallRules } from "./network.js";

it("writes the firewall of the plan", () => {
  expect(firewallRules("ens5", 2)).toMatchInlineSnapshot(`
    "add table inet front_door
    delete table inet front_door
    table inet front_door {
      # Each sandbox may only use its own address.
      set guests {
        type ifname . ipv4_addr
        elements = { "tap1" . 10.9.1.2, "tap2" . 10.9.2.2 }
      }
      # The person sandboxes that run now.
      set live {
        type ipv4_addr
      }
      chain forward {
        type filter hook forward priority filter; policy drop;
        iifname "tap*" jump from_sandbox
        iifname "ens5" oifname "tap*" ct state established,related accept
        iifname "ens5" oifname "tap1" ip daddr 10.9.1.2 tcp dport 443 accept
      }
      chain from_sandbox {
        meta nfproto ipv6 drop
        iifname . ip saddr != @guests drop
        # A dead sandbox says nothing, so the front door would wait on it. The host
        # answers in its place. This stands before the rule for open connections.
        iifname "tap1" ip daddr 10.9.0.0/16 ip daddr != @live meta l4proto tcp reject with tcp reset
        ct state established,related accept
        iifname "tap1" ip daddr @live tcp dport 7000 accept
        ip daddr 169.254.169.254 reject
        ip daddr 169.254.169.253 meta l4proto { tcp, udp } th dport 53 accept
        ip daddr { 10.0.0.0/8, 100.64.0.0/10, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16 } reject
        oifname "ens5" tcp dport 443 accept
        reject
      }
      chain input {
        type filter hook input priority filter; policy accept;
        iifname "tap1" ip saddr 10.9.1.2 ip daddr 10.9.1.1 tcp dport 8080 accept
        tcp dport 8080 drop
        iifname "tap1" ip saddr 10.9.1.2 ip daddr 10.9.1.1 tcp dport 443 accept
        ip daddr 10.9.1.1 tcp dport 443 drop
        iifname "tap*" jump to_host
      }
      chain to_host {
        meta nfproto ipv6 drop
        iifname . ip saddr != @guests drop
        ct state established,related accept
        reject
      }
      chain prerouting {
        type nat hook prerouting priority dstnat; policy accept;
        iifname "ens5" tcp dport 443 dnat ip to 10.9.1.2:443
      }
      chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        iifname "tap*" oifname "ens5" masquerade
      }
    }
    "
  `);
});

it("opens the firewall before any device, and removes both", async () => {
  const { system, commands, taps, owned } = createRecordingSystem();
  owned.add("tap9");
  taps.add("tap9"); // left by a launcher that was killed
  const network = createNetwork(system, 2);
  await network.open();
  expect(commands).toContain("ip link delete tap9");
  const rules = commands.findIndex((c) => c.includes("chain forward"));
  expect(rules).toBeLessThan(commands.indexOf("ip link delete tap9"));
  expect(commands.slice(commands.indexOf("create owned tap1"))).toEqual([
    "create owned tap1",
    "ip address add 10.9.1.1/30 dev tap1",
    "ip link set tap1 up",
    "create owned tap2",
    "ip address add 10.9.2.1/30 dev tap2",
    "ip link set tap2 up",
  ]);
  await network.close();
  expect(taps).toEqual(new Set());
});

it("never drops the firewall during recovery or deletes foreign taps", async () => {
  const { system, taps, commands } = createRecordingSystem();
  taps.add("tap99");
  const network = createNetwork(system, 2);
  await network.open();
  expect(commands.some((c) => c.endsWith("delete table inet front_door"))).toBe(
    false,
  );
  await network.close();
  expect(taps).toEqual(new Set(["tap99"]));
});

it("rolls back a tap when assigning its alias fails", async () => {
  const { system, taps } = createRecordingSystem();
  const run = system.run;
  system.run = async (cmd, args) => {
    if (cmd === "python3" && args.includes("tap2")) throw new Error("alias");
    return run(cmd, args);
  };
  const network = createNetwork(system, 2);
  await expect(network.open()).rejects.toThrow("alias");
  await network.close();
  expect(taps.size).toBe(0);
});
