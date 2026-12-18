/**
 * The host's network: one tap device per place, and the firewall of the plan's
 * section 5.1. The rules protect against a broken sandbox. They do not protect
 * against the host, which sets them.
 */

import { CommandFailed, type HostSystem } from "./system.js";

/** Place 1 is the front door; people get 2 and up. */
export const FRONT_PLACE = 1;
/**
 * The front door reaches the launcher here, on its own gateway address. The
 * image build reads this line and puts the number in the measured image.
 */
export const CONTROL_PORT = 8080;
/** The person sandbox's keeper listens here. */
export const HANDOFF_PORT = 7000;

/** Amazon's resolver. The same address in every VPC, so it can be in the image. */
const VPC_DNS = "169.254.169.253";
const METADATA = "169.254.169.254";
const OWNER = "front-door-launcher";
const TABLE = "inet front_door";

export const tapName = (place: number) => `tap${place}`;
export const guestAddress = (place: number) => `10.9.${place}.2`;
export const gatewayAddress = (place: number) => `10.9.${place}.1`;

/** `places` counts the front door. `uplink` is the host's own network device. */
export function firewallRules(uplink: string, places: number): string {
  const front = tapName(FRONT_PLACE);
  const guests = Array.from(
    { length: places },
    (_, i) => `"${tapName(i + 1)}" . ${guestAddress(i + 1)}`,
  );
  return `add table ${TABLE}
delete table ${TABLE}
table ${TABLE} {
  # Each sandbox may only use its own address.
  set guests {
    type ifname . ipv4_addr
    elements = { ${guests.join(", ")} }
  }
  # The person sandboxes that run now.
  set live {
    type ipv4_addr
  }
  chain forward {
    type filter hook forward priority filter; policy drop;
    iifname "tap*" jump from_sandbox
    iifname "${uplink}" oifname "tap*" ct state established,related accept
    iifname "${uplink}" oifname "${front}" ip daddr ${guestAddress(FRONT_PLACE)} tcp dport 443 accept
  }
  chain from_sandbox {
    meta nfproto ipv6 drop
    iifname . ip saddr != @guests drop
    # A dead sandbox says nothing, so the front door would wait on it. The host
    # answers in its place. This stands before the rule for open connections.
    iifname "${front}" ip daddr 10.9.0.0/16 ip daddr != @live meta l4proto tcp reject with tcp reset
    ct state established,related accept
    iifname "${front}" ip daddr @live tcp dport ${HANDOFF_PORT} accept
    ip daddr ${METADATA} reject
    ip daddr ${VPC_DNS} meta l4proto { tcp, udp } th dport 53 accept
    ip daddr { 10.0.0.0/8, 100.64.0.0/10, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16 } reject
    oifname "${uplink}" tcp dport 443 accept
    reject
  }
  chain input {
    type filter hook input priority filter; policy accept;
    iifname "${front}" ip saddr ${guestAddress(FRONT_PLACE)} ip daddr ${gatewayAddress(FRONT_PLACE)} tcp dport ${CONTROL_PORT} accept
    tcp dport ${CONTROL_PORT} drop
    iifname "${front}" ip saddr ${guestAddress(FRONT_PLACE)} ip daddr ${gatewayAddress(FRONT_PLACE)} tcp dport 443 accept
    ip daddr ${gatewayAddress(FRONT_PLACE)} tcp dport 443 drop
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
    iifname "${uplink}" tcp dport 443 dnat ip to ${guestAddress(FRONT_PLACE)}:443
  }
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    iifname "tap*" oifname "${uplink}" masquerade
  }
}
`;
}

export interface Network {
  open(signal?: AbortSignal): Promise<void>;
  /** Before a sandbox starts on this place. */
  admit(place: number, signal: AbortSignal): Promise<void>;
  /** Resets its open connections from now on. Before its process is killed. */
  expel(place: number): Promise<void>;
  /** Forgets what it left in the kernel. After its process is gone. */
  clear(place: number): Promise<void>;
  /** Leaves no device, rule or connection behind. Also clears an old run. */
  close(): Promise<void>;
}

// A transient tap vanishes when its descriptor closes. Persist it only
// after marking ownership, even if this process dies during setup.
const createTap = `
import fcntl, os, struct, sys
name, owner = sys.argv[1:]
fd = os.open("/dev/net/tun", os.O_RDWR)
# TUNSETIFF with IFF_TAP | IFF_NO_PI | IFF_TUN_EXCL
fcntl.ioctl(fd, 0x400454ca, struct.pack("16sH22x", name.encode(), 0x9002))
with open("/sys/class/net/" + name + "/ifalias", "w") as alias:
    alias.write(owner)
fcntl.ioctl(fd, 0x400454cb, 1)  # TUNSETPERSIST
`;

export function createNetwork(system: HostSystem, places: number): Network {
  // As an argument: nft cannot read the kind of pipe that Node gives a child.
  const nft = (rules: string) => system.run("nft", [rules]);

  let installed = false;

  async function removeDevices(recovery: boolean) {
    const links = JSON.parse(
      await system.run("ip", ["-json", "link", "show"]),
    ) as { ifname: string }[];
    for (const { ifname } of links) {
      const match = /^tap([1-9]\d{0,2})$/.exec(ifname);
      if (!match) continue;
      const owner = await system.read(`/sys/class/net/${ifname}/ifalias`);
      if (owner.trim() !== OWNER) continue;
      if (recovery) await clear(Number(match[1]));
      await system.run("ip", ["link", "delete", ifname]);
    }
  }

  async function expel(place: number) {
    if (place === FRONT_PLACE) return;
    const element = `element ${TABLE} live { ${guestAddress(place)} }`;
    // Adding first makes this safe when the address is not there.
    await nft(`add ${element}\ndelete ${element}`);
  }

  async function clear(place: number) {
    // Again, for a launch that let the address in meanwhile.
    await expel(place);
    const address = guestAddress(place);
    // Otherwise an open connection stays in the table for five days. The
    // command fails when there is nothing to delete.
    for (const side of ["--orig-src", "--orig-dst", "--reply-src"]) {
      try {
        await system.run("conntrack", ["--delete", side, address]);
      } catch (error) {
        if (!(
          error instanceof CommandFailed &&
          error.status === 1 &&
          /^conntrack v[^\n]*?: 0 flow entries have been deleted\.?$/.test(
            error.stderr.trim(),
          )
        ))
          throw error;
      }
    }
  }

  return {
    async open(signal) {
      const [route] = JSON.parse(
        await system.run("ip", ["-json", "route", "show", "default"]),
      ) as { dev: string }[];
      if (!route) throw new Error("the host has no default route");

      // The rules come first, so no device is ever open without them.
      await nft(firewallRules(route.dev, places));
      await removeDevices(true);
      installed = true;
      await system.write("/proc/sys/net/ipv4/ip_forward", "1");
      for (let place = 1; place <= places; place++) {
        signal?.throwIfAborted();
        const tap = tapName(place);
        await system.run("python3", ["-c", createTap, tap, OWNER]);
        await system.run("ip", [
          "address",
          "add",
          `${gatewayAddress(place)}/30`,
          "dev",
          tap,
        ]);
        await system.run("ip", ["link", "set", tap, "up"]);
      }
    },

    async admit(place, signal) {
      // The last sandbox here had another hardware address. Until the old entry
      // expired, the first connection to the next one took 0.8 s.
      signal.throwIfAborted();
      await system.run("ip", ["neigh", "flush", "dev", tapName(place)], {
        signal,
      });
      signal.throwIfAborted();
      if (place === FRONT_PLACE) return;
      await system.run(
        "nft",
        [`add element ${TABLE} live { ${guestAddress(place)} }`],
        { signal },
      );
    },

    expel,

    clear,

    async close() {
      if (!installed) return;
      await removeDevices(false);
      await nft(`add table ${TABLE}\ndelete table ${TABLE}`);
    },
  };
}
