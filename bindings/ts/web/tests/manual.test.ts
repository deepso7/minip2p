import { readFile } from "node:fs/promises";

import { afterEach, expect, test, vi } from "vitest";

const wasmBytes = async (): Promise<Uint8Array<ArrayBuffer>> =>
  new Uint8Array(
    await readFile(new URL("../wasm/minip2p_web_bg.wasm", import.meta.url))
  );

afterEach(() => {
  vi.unstubAllGlobals();
});

test("the manual entry loads nothing at import, and initMinip2p({ wasm }) loads the given bytes", async () => {
  const fetch = vi.fn(() =>
    Promise.resolve(new Response("missing", { status: 404 }))
  );
  vi.stubGlobal("fetch", fetch);

  const web = await import("../src/manual.js");
  expect(fetch).not.toHaveBeenCalled();
  const secretKey = new Uint8Array([
    8,
    1,
    18,
    32,
    ...new Uint8Array(32).fill(1),
  ]);
  expect(() => web.Minip2p.create({ secretKey })).toThrow(/initMinip2p/u);

  await expect(web.initMinip2p()).rejects.toThrow();
  expect(fetch).toHaveBeenCalledTimes(1);
  await web.initMinip2p({ wasm: await wasmBytes() });

  const endpoint = web.Minip2p.create({ secretKey });
  expect(endpoint.peerId()).toMatch(/^12D3KooW/u);
  expect(endpoint.peerId()).toBe(web.peerIdFromSecretKey(secretKey));
  expect(web.generateSecretKey()).toHaveLength(68);
  expect(endpoint.listenAddrs()).toEqual([]);
  await expect(endpoint.close()).resolves.toMatchObject({
    outcome: "Drained",
    reason: "close",
  });

  expect(() =>
    web.Minip2p.create({ listen: ["/ip4/0.0.0.0/udp/0/quic-v1"], secretKey })
  ).toThrow(web.InvalidConfigError);
  expect(() => web.Minip2p.create({ mdns: true, secretKey })).toThrow(
    /multicast/u
  );
  let limitsError: unknown;
  try {
    web.Minip2p.create({
      limits: { quic: { streamReceiveWindow: 4_000_000 } },
      secretKey,
    });
  } catch (error) {
    limitsError = error;
  }
  expect(limitsError).toBeInstanceOf(web.InvalidConfigError);
  expect(limitsError).toMatchObject({
    capability: "Transport",
    message: expect.stringMatching(/omit limits/u),
  });

  await web.Minip2p.create({
    secretKey,
    timeouts: { identifyMs: 20_000 },
  }).close();
  expect(() =>
    web.Minip2p.create({ secretKey, timeouts: { pingMs: 0 } })
  ).toThrow(/ping_ms/u);
  expect(() =>
    web.Minip2p.create({ secretKey: new Uint8Array(32).fill(1) })
  ).toThrow(/PrivateKey protobuf/u);
});

test("the browser takes hybrid keys and refuses Require post-quantum policies", async () => {
  vi.resetModules();
  const web = await import("../src/manual.js");
  await web.initMinip2p({ wasm: await wasmBytes() });

  const hybrid = web.generateHybridSecretKey();
  expect(hybrid).toHaveLength(70);
  const endpoint = web.Minip2p.create({
    pqAuthPolicy: "prefer",
    pqKexPolicy: "prefer",
    secretKey: hybrid,
  });
  expect(endpoint.peerId()).toBe(web.peerIdFromSecretKey(hybrid));
  expect(endpoint.peerId()).not.toMatch(/^12D3KooW/u);
  await endpoint.close();

  for (const rejected of [
    { pqKexPolicy: "require" },
    { pqKexPolicy: "classical" },
    { pqAuthPolicy: "require", pqKexPolicy: "require" },
  ] as const) {
    let error: unknown;
    try {
      web.Minip2p.create({ ...rejected, secretKey: hybrid });
    } catch (error_) {
      error = error_;
    }
    expect(error).toBeInstanceOf(web.InvalidConfigError);
    expect(error).toMatchObject({
      capability: "Options",
      message: expect.stringMatching(/"prefer" post-quantum policy/u),
    });
  }
});

test("initMinip2p({ wasm }) takes a promised URL", async () => {
  vi.resetModules();
  const url = "https://cdn.example/minip2p_web_bg.wasm";
  const bytes = await wasmBytes();
  const fetch = vi.fn((input: unknown) =>
    Promise.resolve(
      String(input) === url
        ? new Response(bytes, {
            headers: { "Content-Type": "application/wasm" },
          })
        : new Response("missing", { status: 404 })
    )
  );
  vi.stubGlobal("fetch", fetch);

  const web = await import("../src/manual.js");
  await web.initMinip2p({ wasm: Promise.resolve(new URL(url)) });

  expect(fetch).toHaveBeenCalledTimes(1);
  expect(web.generateSecretKey()).toHaveLength(68);
});
