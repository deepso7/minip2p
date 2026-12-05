import { describeAdapterContract } from "@minip2p/test-fixtures/adapter-contract";
import type {
  NativeConnectionInfo,
  NativeEventLiteral,
} from "@minip2p/test-fixtures/adapter-contract";
import { afterEach, expect, test, vi } from "vitest";

import { Minip2p } from "../src/adapter";
import {
  ConfigCapability,
  CongestionController,
  ConnectTarget_Tags,
  FfiError,
  PathKind,
  PqAuthPolicy,
  PqKexPolicy,
  TimeoutLimit,
  WindowLimit,
} from "../src/generated/minip2p_ffi_core";
import { FakeNativeEndpoint } from "./fake-native-endpoint";

vi.mock("../src/native", async () => {
  const { nativeModuleMock } = await import("./fake-native-endpoint");
  return nativeModuleMock();
});

vi.mock("../src/NativeMinip2p", () => ({
  default: { setMdnsEnabled: vi.fn() },
}));

/** The generated UniFFI value of a runtime-neutral native path. */
const generatedPath = (path: NativeConnectionInfo["path"]): PathKind => {
  if (path.tag === "Relayed") {
    return PathKind.Relayed.new(path.inner);
  }
  return path.tag === "Punched"
    ? PathKind.Punched.new()
    : PathKind.Direct.new();
};

const CONGESTION_CONTROLLER_NAMES = {
  [CongestionController.Bbr]: "bbr",
  [CongestionController.Cubic]: "cubic",
  [CongestionController.NewReno]: "newReno",
} satisfies Record<CongestionController, string>;

/**
 * Native limits in the runtime-neutral backend form: generated UniFFI
 * window and timeout enums back to `bigint | "unlimited" | "never"`, the
 * congestion controller back to its name, unset fields dropped.
 */
const neutralLimits = (value: unknown): unknown => {
  if (typeof value !== "object" || value === null) {
    return value;
  }
  if (value instanceof WindowLimit.Unlimited) {
    return "unlimited";
  }
  if (value instanceof TimeoutLimit.Never) {
    return "never";
  }
  if (value instanceof WindowLimit.Bounded) {
    return value.inner.bytes;
  }
  if (value instanceof TimeoutLimit.AfterMs) {
    return value.inner.ms;
  }
  return Object.fromEntries(
    Object.entries(value)
      .filter(([, field]) => field !== undefined)
      .map(([key, field]) => [
        key,
        key === "congestionController"
          ? CONGESTION_CONTROLLER_NAMES[field as CongestionController]
          : neutralLimits(field),
      ])
  );
};

const PQ_KEX_POLICY_NAMES = {
  [PqKexPolicy.Classical]: "classical",
  [PqKexPolicy.Prefer]: "prefer",
  [PqKexPolicy.Require]: "require",
} satisfies Record<PqKexPolicy, string>;

const PQ_AUTH_POLICY_NAMES = {
  [PqAuthPolicy.Prefer]: "prefer",
  [PqAuthPolicy.Require]: "require",
} satisfies Record<PqAuthPolicy, string>;

/** A generated UniFFI policy enum back to its runtime-neutral name. */
const neutralPolicy = <P extends number>(
  policy: P | undefined,
  names: Record<P, string>
): string | undefined => (policy === undefined ? undefined : names[policy]);

afterEach(() => {
  FakeNativeEndpoint.latest = undefined;
});

test("inbound stream limits reach UniFFI as a map", () => {
  const endpoint = Minip2p.create({
    inboundStreamLimits: { "/chat/1": 4 },
    secretKey: new Uint8Array(32),
  });
  expect(FakeNativeEndpoint.current().config).toMatchObject({
    inboundStreamLimits: new Map([["/chat/1", 4]]),
  });
  endpoint.close();
});

describeAdapterContract("React Native", {
  create: (config = {}) =>
    Minip2p.create({ ...config, secretKey: new Uint8Array(32) }),
  native: () => {
    const fake = FakeNativeEndpoint.current();
    return {
      abandoned: fake.abandoned,
      cancelledConnects: fake.cancelledConnects,
      closeTimeouts: fake.stopTimeouts,
      config: {
        ...(fake.config as object),
        limits: neutralLimits((fake.config as { limits?: unknown }).limits),
        pqAuthPolicy: neutralPolicy(
          (fake.config as { pqAuthPolicy?: PqAuthPolicy }).pqAuthPolicy,
          PQ_AUTH_POLICY_NAMES
        ),
        pqKexPolicy: neutralPolicy(
          (fake.config as { pqKexPolicy?: PqKexPolicy }).pqKexPolicy,
          PQ_KEX_POLICY_NAMES
        ),
      },
      connectTargets: fake.connectTargets.map((target) =>
        target.tag === ConnectTarget_Tags.Peer
          ? { kind: "peer" as const, peerId: target.inner.peerId }
          : { addresses: target.inner.addresses, kind: "addresses" as const }
      ),
      consumed: fake.consumed,
      deliver: (events: readonly NativeEventLiteral[]) => {
        fake.enqueue([...events], []);
        fake.ring();
      },
      setCloseUnfinished: (unfinished) => {
        fake.closeReport.unfinished = [...unfinished];
      },
      setConnectionInfo: (info) => {
        fake.connection = { ...info, path: generatedPath(info.path) };
      },
      setLiveConnection: (connId) => {
        fake.liveConnId = connId;
      },
      setNextStream: (connId, streamId) => {
        fake.nextStream = { connId, streamId };
      },
      writes: fake.writes,
      writtenData: fake.writtenData,
    };
  },
  rejectNextTransportConfig: (detail) => {
    FakeNativeEndpoint.constructError = new FfiError.InvalidConfig({
      capability: ConfigCapability.Transport,
      detail,
    });
  },
});
