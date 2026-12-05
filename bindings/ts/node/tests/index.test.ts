/* oxlint-disable func-style, no-await-in-loop, no-use-before-define, promise/avoid-new -- The real network fixtures bridge process readiness and bounded polling into async tests. */

import { spawn } from "node:child_process";
import { once } from "node:events";
import path from "node:path";
import { setTimeout as delay } from "node:timers/promises";

import * as coreSdk from "@minip2p/core";
import {
  BackpressureError,
  InvalidConfigError,
  MessageTooLargeError,
  NotPermittedError,
} from "@minip2p/core";
import { describe, expect, test } from "vitest";

import * as nodeSdk from "../src/index.js";

describe("@minip2p/node", () => {
  test("re-exports every runtime SDK value by identity", () => {
    for (const [name, value] of Object.entries(coreSdk)) {
      expect(nodeSdk, `missing @minip2p/core export ${name}`).toHaveProperty(
        name
      );
      expect(Reflect.get(nodeSdk, name)).toBe(value);
    }
  });

  test("creates, starts, and closes a QUIC endpoint", async () => {
    const endpoint = nodeSdk.Minip2p.create({
      listen: ["/ip4/127.0.0.1/udp/0/quic-v1"],
      secretKey: nodeSdk.generateSecretKey(),
    });

    expect(endpoint.peerId()).toMatch(/^12D3Koo/u);
    expect(endpoint.listenAddrs()).toHaveLength(1);
    expect(endpoint.isRunning()).toBe(true);

    const closing = endpoint.close();
    expect(endpoint.isRunning()).toBe(false);
    await expect(closing).resolves.toEqual({
      outcome: "Drained",
      reason: "close",
      unfinished: [],
    });
  });

  test("secret keys are libp2p PrivateKey protobufs", () => {
    const ed25519 = nodeSdk.generateSecretKey();
    expect(ed25519).toHaveLength(68);
    expect(nodeSdk.peerIdFromSecretKey(ed25519)).toMatch(/^12D3Koo/u);
    const hybrid = nodeSdk.generateHybridSecretKey();
    expect(hybrid).toHaveLength(70);
    expect(nodeSdk.peerIdFromSecretKey(hybrid)).not.toMatch(/^12D3Koo/u);
    expect(() => nodeSdk.peerIdFromSecretKey(new Uint8Array(32))).toThrow(
      /PrivateKey protobuf/u
    );
  });

  test("a strict post-quantum endpoint needs a hybrid key", async () => {
    const strict = {
      listen: ["/ip4/127.0.0.1/udp/0/quic-v1"],
      pqAuthPolicy: "require",
      pqKexPolicy: "require",
    } as const;
    expect(() =>
      nodeSdk.Minip2p.create({
        ...strict,
        secretKey: nodeSdk.generateSecretKey(),
      })
    ).toThrow(InvalidConfigError);
    expect(() =>
      nodeSdk.Minip2p.create({
        listen: ["/ip4/127.0.0.1/udp/0/quic-v1"],
        pqAuthPolicy: "require",
        secretKey: nodeSdk.generateHybridSecretKey(),
      })
    ).toThrow(/PqKexPolicy::Require/u);

    const a = nodeSdk.Minip2p.create({
      ...strict,
      secretKey: nodeSdk.generateHybridSecretKey(),
    });
    try {
      const b = nodeSdk.Minip2p.create({
        ...strict,
        secretKey: nodeSdk.generateHybridSecretKey(),
      });
      try {
        await a.connect(b.listenAddrs()[0], { timeoutMs: 10_000 });
        expect(a.connectedPeers()).toContain(b.peerId());
      } finally {
        await b.close(0);
      }
    } finally {
      await a.close(0);
    }
  });

  test("closing within zero reports the connected peer unfinished", async () => {
    const a = createQuicEndpoint();
    const b = createQuicEndpoint();

    try {
      await a.connect(b.listenAddrs()[0], { timeoutMs: 10_000 });
      await expect(a.close(0)).resolves.toEqual({
        outcome: "DeadlineExpired",
        reason: "close",
        unfinished: [b.peerId()],
      });
    } finally {
      await Promise.all([a.close(0), b.close(0)]);
    }
  });

  test("reserves the configured signed-discovery topic", () => {
    const topic = "node-discovery";
    const endpoint = nodeSdk.Minip2p.create({
      discovery: {
        autoDial: false,
        beaconIntervalMs: 1234,
        peerTtlMs: 5678,
        topic,
      },
      listen: ["/ip4/127.0.0.1/udp/0/quic-v1"],
      mdns: {
        autoDial: false,
        enableIpv6: false,
        interfaceRefreshMs: 111,
        maxAnnouncedAddrs: 12,
        maxPacketBytes: 1300,
        queryIntervalMs: 222,
        ttlMs: 444,
      },
      secretKey: nodeSdk.generateSecretKey(),
    });

    try {
      const unsubscribe = () => endpoint.unsubscribe(topic);
      expect(unsubscribe).toThrow(NotPermittedError);
      expect(unsubscribe).toThrow(
        /^the discovery topic is reserved while discovery is enabled$/u
      );
    } finally {
      endpoint.close();
    }
  });

  test("oversized publishes throw MessageTooLargeError", () => {
    const endpoint = createPubsubEndpoint();

    try {
      expect(() =>
        endpoint.publish("node-large", new Uint8Array(64 * 1024 + 1))
      ).toThrow(MessageTooLargeError);
    } finally {
      endpoint.close();
    }
  });

  test("untyped native errors keep their message and expose the variant tag", () => {
    const relay = `/ip4/127.0.0.1/udp/4001/quic-v1/p2p/${nodeSdk.peerIdFromSecretKey(
      nodeSdk.generateSecretKey()
    )}`;
    expect(() => nodeSdk.circuitAddress(relay, "not-a-peer")).toThrow(
      expect.objectContaining({
        code: "InvalidPeerId",
        detail: expect.any(String),
        message: expect.stringMatching(/^invalid peer id: /u),
      })
    );
  });

  test("an invalid mDNS option is an mDNS config error", () => {
    expect(createWithUndersizedMdnsPackets).toThrow(InvalidConfigError);
    expect(createWithUndersizedMdnsPackets).toThrow(
      expect.objectContaining({ capability: "Mdns" })
    );
  });

  test("a zero timeout is an Options config error naming the field", () => {
    expect(createWithZeroIdentify).toThrow(InvalidConfigError);
    expect(createWithZeroIdentify).toThrow(
      expect.objectContaining({
        capability: "Options",
        detail: expect.stringMatching(/identify_ms/u),
      })
    );
  });

  test("Connection targets settle through the native endpoint", async () => {
    const a = createDualStackEndpoint();
    const b = createDualStackEndpoint();
    const announced: number[] = [];
    a.on("connectionEstablished", ({ connId }) => announced.push(connId));
    a.on("connectionReplaced", ({ newConnId }) => announced.push(newConnId));

    try {
      const [first, ...rest] = b.listenAddrs();
      if (first === undefined) {
        throw new Error("b has no listen address");
      }
      const result = await a.connect([first, ...rest], { timeoutMs: 10_000 });
      expect(result.peerId).toBe(b.peerId());
      await expect
        .poll(() =>
          announced.includes(a.connectionInfo(b.peerId())?.connId ?? -1)
        )
        .toBe(true);

      const stranger = nodeSdk.peerIdFromSecretKey(nodeSdk.generateSecretKey());
      await expect(
        a.connect(stranger, { timeoutMs: 10_000 })
      ).rejects.toMatchObject({ name: "ConnectFailedError" });
    } finally {
      a.close();
      b.close();
    }
  });

  test("two endpoints exchange stream data over QUIC loopback", async () => {
    const protocol = "/minip2p/node-loopback/1";
    const createEndpoint = () =>
      nodeSdk.Minip2p.create({
        listen: ["/ip4/127.0.0.1/udp/0/quic-v1"],
        protocols: [protocol],
        secretKey: nodeSdk.generateSecretKey(),
      });
    const a = createEndpoint();
    const b = createEndpoint();

    try {
      await a.connect(b.listenAddrs()[0], { timeoutMs: 10_000 });
      await Promise.all([
        a.waitPeerReady(b.peerId(), { timeoutMs: 10_000 }),
        b.waitPeerReady(a.peerId(), { timeoutMs: 10_000 }),
      ]);

      const publicKey = a.peerInfo(b.peerId())?.publicKey;
      expect(publicKey).toBeInstanceOf(ArrayBuffer);
      if (!(publicKey instanceof ArrayBuffer)) {
        throw new TypeError(
          "Identify did not return an ArrayBuffer public key"
        );
      }
      expect(publicKey.byteLength).toBe(36);
      expect([...new Uint8Array(publicKey).subarray(0, 4)]).toEqual([
        0x08, 0x01, 0x12, 0x20,
      ]);

      const inboundPromise = b.once("stream", { timeoutMs: 10_000 });
      const outbound = await a.openStream(b.peerId(), protocol, {
        timeoutMs: 10_000,
      });
      const inbound = await inboundPromise;

      await outbound.write("hello from a");
      expect(new TextDecoder().decode(await inbound.read())).toBe(
        "hello from a"
      );

      await inbound.write("hello from b");
      expect(new TextDecoder().decode(await outbound.read())).toBe(
        "hello from b"
      );
    } finally {
      a.close();
      b.close();
    }
  }, 15_000);

  test("two endpoints exchange stream data over TCP loopback", async () => {
    const protocol = "/minip2p/node-tcp-loopback/1";
    const createEndpoint = () =>
      nodeSdk.Minip2p.create({
        listen: ["/ip4/127.0.0.1/tcp/0"],
        protocols: [protocol],
        secretKey: nodeSdk.generateSecretKey(),
      });
    const a = createEndpoint();
    const b = createEndpoint();

    try {
      await a.connect(b.listenAddrs()[0], { timeoutMs: 10_000 });
      await Promise.all([
        a.waitPeerReady(b.peerId(), { timeoutMs: 10_000 }),
        b.waitPeerReady(a.peerId(), { timeoutMs: 10_000 }),
      ]);

      const inboundPromise = b.once("stream", { timeoutMs: 10_000 });
      const outbound = await a.openStream(b.peerId(), protocol, {
        timeoutMs: 10_000,
      });
      const inbound = await inboundPromise;

      await outbound.write("hello over tcp");
      expect(new TextDecoder().decode(await inbound.read())).toBe(
        "hello over tcp"
      );
    } finally {
      a.close();
      b.close();
    }
  }, 15_000);

  test("a write past the native send caps completes in order before the FIN", async () => {
    const protocol = "/minip2p/node-tcp-bulk/1";
    const createEndpoint = () =>
      nodeSdk.Minip2p.create({
        listen: ["/ip4/127.0.0.1/tcp/0"],
        protocols: [protocol],
        secretKey: nodeSdk.generateSecretKey(),
      });
    const a = createEndpoint();
    const b = createEndpoint();

    try {
      await a.connect(b.listenAddrs()[0], { timeoutMs: 10_000 });
      await a.waitPeerReady(b.peerId(), { timeoutMs: 10_000 });
      const inboundPromise = b.once("stream", { timeoutMs: 10_000 });
      const outbound = await a.openStream(b.peerId(), protocol, {
        timeoutMs: 10_000,
      });
      const inbound = await inboundPromise;

      const payload = Uint8Array.from(
        { length: 1024 * 1024 },
        (_, index) => index % 251
      );
      const written = outbound.write(payload);
      outbound.closeWrite();
      const received: Uint8Array[] = [];
      for await (const chunk of inbound) {
        received.push(chunk);
      }
      await written;
      expect(Buffer.concat(received).equals(Buffer.from(payload))).toBe(true);
    } finally {
      a.close();
      b.close();
    }
  }, 20_000);

  test.each([
    ["TCP", "/ip4/127.0.0.1/tcp/0", 16 * 1024 * 1024],
    ["QUIC", "/ip4/127.0.0.1/udp/0/quic-v1", 16 * 1024 * 1024],
  ])(
    "a bulk transfer to a slow reader over %s holds the writer back and loses nothing",
    async (_transport, listen, size) => {
      const protocol = "/minip2p/node-slow-reader/1";
      const createEndpoint = () =>
        nodeSdk.Minip2p.create({
          listen: [listen],
          protocols: [protocol],
          secretKey: nodeSdk.generateSecretKey(),
        });
      const a = createEndpoint();
      const b = createEndpoint();

      try {
        await a.connect(b.listenAddrs()[0], { timeoutMs: 10_000 });
        await a.waitPeerReady(b.peerId(), { timeoutMs: 10_000 });
        const inboundPromise = b.once("stream", { timeoutMs: 10_000 });
        const outbound = await a.openStream(b.peerId(), protocol, {
          timeoutMs: 10_000,
        });
        const inbound = await inboundPromise;
        const payload = Uint8Array.from({ length: size }, (_, i) => i % 251);
        let accepted = false;
        const written = (async () => {
          await outbound.write(payload);
          accepted = true;
        })();
        outbound.closeWrite();

        await delay(500);
        expect(accepted).toBe(false);

        const received: Uint8Array[] = [];
        let chunks = 0;
        for await (const chunk of inbound) {
          received.push(chunk);
          chunks += 1;
          if (chunks % 8 === 0) {
            await delay(1);
          }
        }
        await written;
        expect(Buffer.concat(received).equals(Buffer.from(payload))).toBe(true);
      } finally {
        a.close();
        b.close();
      }
    },
    30_000
  );

  test("two endpoints establish a circuit-relay path", async () => {
    const relay = await startRelay();
    const createEndpoint = () =>
      nodeSdk.Minip2p.create({
        forceRelay: true,
        listen: ["/ip4/127.0.0.1/udp/0/quic-v1"],
        relays: [relay.address],
        secretKey: nodeSdk.generateSecretKey(),
      });
    const a = createEndpoint();
    const b = createEndpoint();

    try {
      await Promise.all([
        a.once("relayReserved", { timeoutMs: 10_000 }),
        b.once("relayReserved", { timeoutMs: 10_000 }),
      ]);
      const result = await a.connect(b.peerId(), { timeoutMs: 10_000 });

      expect(result.path).toEqual({
        kind: "relayed",
        relayPeerId: b.activeReservation()?.relayPeerId,
      });
    } finally {
      a.close();
      b.close();
      await relay.close();
    }
  }, 20_000);

  test("drains a native event flood without losing messages", async () => {
    const deadline = Date.now() + 25_000;
    const topic = "node-event-flood";
    const a = createPubsubEndpoint();
    const b = createPubsubEndpoint();
    let received = 0;
    b.on("message", () => {
      received += 1;
    });
    a.subscribe(topic);
    b.subscribe(topic);

    try {
      const subscribed = a.once("peerSubscribed", {
        timeoutMs: remainingMs(deadline),
      });
      await Promise.all([
        a.connect(b.listenAddrs()[0], {
          timeoutMs: remainingMs(deadline),
        }),
        a.waitPeerReady(b.peerId(), { timeoutMs: remainingMs(deadline) }),
        b.waitPeerReady(a.peerId(), { timeoutMs: remainingMs(deadline) }),
        subscribed,
      ]);

      const messageCount = 512;
      for (let index = 0; index < messageCount; index += 1) {
        await publishWithBackpressure(
          a,
          topic,
          new TextEncoder().encode(index.toString()),
          deadline
        );
      }
      for (;;) {
        if (received === messageCount || Date.now() >= deadline) {
          break;
        }
        await delay(Math.min(10, remainingMs(deadline)));
      }

      expect(received).toBe(messageCount);
    } finally {
      a.close();
      b.close();
    }
  }, 30_000);
});

function createWithUndersizedMdnsPackets(): nodeSdk.Minip2p {
  return nodeSdk.Minip2p.create({
    listen: ["/ip4/127.0.0.1/udp/0/quic-v1"],
    mdns: { maxPacketBytes: 511 },
    secretKey: nodeSdk.generateSecretKey(),
  });
}

function createWithZeroIdentify(): nodeSdk.Minip2p {
  return nodeSdk.Minip2p.create({
    listen: ["/ip4/127.0.0.1/udp/0/quic-v1"],
    secretKey: nodeSdk.generateSecretKey(),
    timeouts: { identifyMs: 0 },
  });
}

function createPubsubEndpoint(): nodeSdk.Minip2p {
  return nodeSdk.Minip2p.create({
    listen: ["/ip4/127.0.0.1/udp/0/quic-v1"],
    secretKey: nodeSdk.generateSecretKey(),
  });
}

async function publishWithBackpressure(
  endpoint: nodeSdk.Minip2p,
  topic: string,
  data: Uint8Array,
  deadline: number
): Promise<void> {
  for (;;) {
    try {
      endpoint.publish(topic, data);
      return;
    } catch (error) {
      if (!(error instanceof BackpressureError)) {
        throw error;
      }
      if (Date.now() >= deadline) {
        throw new Error(
          "Timed out publishing flood messages under outbound backpressure",
          { cause: error }
        );
      }
      await delay(Math.min(1, remainingMs(deadline)));
    }
  }
}

function remainingMs(deadline: number): number {
  return Math.max(1, deadline - Date.now());
}

async function startRelay(): Promise<{
  readonly address: string;
  readonly close: () => Promise<void>;
}> {
  const repository = path.resolve(import.meta.dirname, "../../../..");
  const executable = path.resolve(
    repository,
    "target/debug",
    process.platform === "win32" ? "minip2p-relay.exe" : "minip2p-relay"
  );
  const child = spawn(
    executable,
    ["--quic", "127.0.0.1:0", "--tcp", "127.0.0.1:0"],
    { stdio: ["ignore", "pipe", "pipe"] }
  );
  let output = "";
  child.stdout.setEncoding("utf-8");
  child.stderr.setEncoding("utf-8");
  const address = await new Promise<string>((resolve, reject) => {
    const timeout = setTimeout(() => {
      child.kill();
      reject(new Error(`Timed out waiting for relay address:\n${output}`));
    }, 10_000);
    const inspect = (chunk: string) => {
      output += chunk;
      const match = output.match(
        /\[relay\] listening=(?<address>\/ip4\/127\.0\.0\.1\/udp\/\d+\/quic-v1\/p2p\/[^\s]+)/u
      );
      if (match?.groups?.address !== undefined) {
        clearTimeout(timeout);
        resolve(match.groups.address);
      }
    };
    child.stdout.on("data", inspect);
    child.stderr.on("data", inspect);
    child.once("error", reject);
    child.once("exit", (code) => {
      clearTimeout(timeout);
      reject(new Error(`Relay exited with code ${code}:\n${output}`));
    });
  });
  return {
    address,
    close: async () => {
      if (child.exitCode === null) {
        child.kill();
        await once(child, "exit");
      }
    },
  };
}

function createQuicEndpoint(): nodeSdk.Minip2p {
  return nodeSdk.Minip2p.create({
    listen: ["/ip4/127.0.0.1/udp/0/quic-v1"],
    secretKey: nodeSdk.generateSecretKey(),
  });
}

function createDualStackEndpoint(): nodeSdk.Minip2p {
  return nodeSdk.Minip2p.create({
    listen: ["/ip4/127.0.0.1/udp/0/quic-v1", "/ip4/127.0.0.1/tcp/0"],
    secretKey: nodeSdk.generateSecretKey(),
  });
}
