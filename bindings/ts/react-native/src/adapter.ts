/* oxlint-disable class-methods-use-this, complexity, func-style, max-classes-per-file, no-use-before-define -- The adapter keeps its contract-complete native endpoint and public SDK subclass together, and uses hoisted conversion helpers. */

import {
  CloseOutcome,
  ConfigCapability,
  DiscoverySource,
  DriverFailureKind,
  EndpointErrorKind,
  IdentifyFailure,
  MdnsFailureKind,
  Minip2pBase,
  NatErrorKind,
  PingFailure,
  Reachability,
} from "@minip2p/core";
import type {
  Bytes,
  IdentifyInfo,
  KnownPeerInfo,
  Minip2pCongestionController,
  Minip2pConfig,
  Minip2pPqAuthPolicy,
  Minip2pPqKexPolicy,
  RelayReservationInfo,
} from "@minip2p/core";
import {
  ConnectionIdMap,
  EventDrain,
  NativeCloseLatch,
  P2pEvent_Tags,
  SettleHandles,
  eventStream,
  resolveEndpointConfig,
  typedFfiError,
  u64ToNumber,
  unfinishedPeers,
} from "@minip2p/core/backend";
import type {
  BackendClosed,
  BackendConnectionInfo,
  BackendConnectTarget,
  BackendEndpointConfig,
  BackendLimits,
  Minip2pBackend,
  Minip2pBackendFactory,
  BackendOpenStream,
  NativeErrorFields,
  P2pEvent,
  PathKind,
} from "@minip2p/core/backend";

import {
  CloseOutcome as NativeCloseOutcome,
  ConfigCapability as NativeConfigCapability,
  CongestionController,
  ConnectTarget,
  PqAuthPolicy,
  PqKexPolicy,
  DiscoverySource as NativeDiscoverySource,
  DriverFailureKind as NativeDriverFailureKind,
  EndpointErrorKind as NativeEndpointErrorKind,
  IdentifyFailure as NativeIdentifyFailure,
  MdnsFailureKind as NativeMdnsFailureKind,
  NatErrorKind as NativeNatErrorKind,
  P2pEndpoint,
  PingFailure as NativePingFailure,
  Reachability as NativeReachability,
  TimeoutLimit,
  WindowLimit,
  circuitAddress as nativeCircuitAddress,
  generateHybridSecretKey as nativeGenerateHybridSecretKey,
  generateSecretKey as nativeGenerateSecretKey,
  peerIdFromSecretKey as nativePeerIdFromSecretKey,
} from "./native";
import type {
  EndpointConfig as NativeEndpointConfig,
  IdentifyInfo as NativeIdentifyInfo,
  KnownPeerInfo as NativeKnownPeerInfo,
  LimitsOptions as NativeLimitsOptions,
  P2pEvent as NativeP2pEvent,
  P2pEventDoorbell,
  RelayReservationInfo as NativeRelayReservationInfo,
} from "./native";
import nativeModule from "./NativeMinip2p";

class ReactNativeBackend implements Minip2pBackend {
  readonly #endpoint: P2pEndpoint;
  readonly #mdnsEnabled: boolean;
  readonly #connectionIds = new ConnectionIdMap();
  /** Native stream identities while their events are in flight (ADR 0012). */
  readonly #settleHandles = new SettleHandles<[bigint, bigint]>();
  #doorbell: P2pEventDoorbell | undefined;
  #events: EventDrain<NativeP2pEvent> | undefined;
  readonly #close = new NativeCloseLatch();
  #started = false;

  constructor(config: Minip2pConfig) {
    this.#mdnsEnabled = config.mdns !== undefined && config.mdns !== false;
    if (this.#mdnsEnabled) {
      nativeModule.setMdnsEnabled(true);
    }
    try {
      this.#endpoint = translateErrors(
        () =>
          new P2pEndpoint(
            toArrayBuffer(config.secretKey),
            nativeEndpointConfig(resolveEndpointConfig(config))
          )
      );
    } catch (error) {
      if (this.#mdnsEnabled) {
        nativeModule.setMdnsEnabled(false);
      }
      throw error;
    }
  }

  start(listener: (event: P2pEvent) => void): void {
    this.#events = new EventDrain(
      (limit) => this.#endpoint.drainEvents(limit),
      (event) => {
        if (event.tag === P2pEvent_Tags.EndpointClosed) {
          this.#events?.stop();
          this.#close.settle({
            outcome: sdkName(ENUMS.CloseOutcome, event.inner.outcome),
            unfinished: unfinishedPeers(event.inner.unfinished),
          });
          return;
        }
        if (this.#close.requested) {
          return;
        }
        const normalized = normalizeEvent(event, this.#connectionIds);
        const stream = eventStream(normalized);
        const native = nativeStreamOf(event);
        if (stream !== undefined && native !== undefined) {
          this.#settleHandles.hold(stream.connId, stream.streamId, native);
        }
        listener(normalized);
      }
    );
    this.#doorbell = {
      onEventsReady: () => {
        this.#events?.ring();
      },
    };
    translateErrors(() => {
      this.#endpoint.start(this.#doorbell as P2pEventDoorbell);
    });
    this.#started = true;
  }

  eventHandled(event: P2pEvent): void {
    const stream = eventStream(event);
    if (stream !== undefined) {
      this.#settleHandles.release(stream.connId, stream.streamId);
    }
  }

  close(timeoutMs: number): Promise<BackendClosed> {
    return this.#close.close(
      this.#started,
      () => {
        this.#endpoint.stop(BigInt(timeoutMs));
      },
      () => {
        this.#release();
      }
    );
  }

  #release(): void {
    try {
      this.#events?.stop();
      this.#endpoint.uniffiDestroy();
      this.#events = undefined;
      this.#doorbell = undefined;
    } finally {
      if (this.#mdnsEnabled) {
        nativeModule.setMdnsEnabled(false);
      }
    }
  }

  peerId(): string {
    return this.#endpoint.peerId();
  }

  listenAddrs(): string[] {
    return this.#endpoint.listenAddrs();
  }

  connectedPeers(): string[] {
    return translateErrors(() => this.#endpoint.connectedPeers());
  }

  isPeerReady(peerId: string): boolean {
    return translateErrors(() => this.#endpoint.isPeerReady(peerId));
  }

  peerInfo(peerId: string): IdentifyInfo | undefined {
    const info = translateErrors(() => this.#endpoint.peerInfo(peerId));
    return info === undefined ? undefined : normalizeIdentifyInfo(info);
  }

  knownPeers(): KnownPeerInfo[] {
    return translateErrors(() =>
      this.#endpoint.knownPeers().map(normalizeKnownPeer)
    );
  }

  discoveryNowMs(): number | undefined {
    const now = translateErrors(() => this.#endpoint.discoveryNowMs());
    return now === undefined ? undefined : u64ToNumber(now, "discoveryNowMs");
  }

  activeReservation(): RelayReservationInfo | undefined {
    const reservation = translateErrors(() =>
      this.#endpoint.activeReservation()
    );
    return reservation === undefined
      ? undefined
      : normalizeReservation(reservation);
  }

  path(peerId: string): PathKind | undefined {
    const path = translateErrors(() => this.#endpoint.path(peerId));
    return path === undefined
      ? undefined
      : (normalizeBigInts(path) as PathKind);
  }

  connectionInfo(peerId: string): BackendConnectionInfo | undefined {
    const info = translateErrors(() => this.#endpoint.connectionInfo(peerId));
    if (info === undefined) {
      return undefined;
    }
    return {
      connId: this.#connectionIds.toPublic(info.connId),
      path: normalizeBigInts(info.path) as PathKind,
      peerId: info.peerId,
      remoteAddr: info.remoteAddr,
      ...(info.readyProtocols !== undefined && {
        readyProtocols: info.readyProtocols,
      }),
    };
  }

  circuitAddress(relayAddress: string, peerId: string): string {
    return translateErrors(() => nativeCircuitAddress(relayAddress, peerId));
  }

  reachability(): Reachability {
    return sdkName(
      ENUMS.Reachability,
      translateErrors(() => this.#endpoint.reachability())
    );
  }

  isRunning(): boolean {
    return this.#endpoint.isRunning();
  }

  resume(): void {
    this.#endpoint.resume();
  }

  subscribe(topic: string): boolean {
    return translateErrors(() => this.#endpoint.subscribe(topic));
  }

  unsubscribe(topic: string): boolean {
    return translateErrors(() => this.#endpoint.unsubscribe(topic));
  }

  publish(topic: string, data: Uint8Array): void {
    translateErrors(() => {
      this.#endpoint.publish(topic, toArrayBuffer(data));
    });
  }

  ping(peerId: string): void {
    translateErrors(() => {
      this.#endpoint.ping(peerId);
    });
  }

  addProtocol(protocolId: string): void {
    translateErrors(() => {
      this.#endpoint.addProtocol(protocolId);
    });
  }

  openStream(peerId: string, protocolId: string): BackendOpenStream {
    const result = translateErrors(() =>
      this.#endpoint.openStream(peerId, protocolId)
    );
    return {
      connId: this.#connectionIds.toPublic(result.connId),
      streamId: u64ToNumber(result.streamId, "streamId"),
    };
  }

  sendStream(connId: number, streamId: number, data: Uint8Array): boolean {
    return translateErrors(() =>
      this.#endpoint.sendStream(
        this.#connectionIds.toNative(connId),
        numberToU64(streamId, "streamId"),
        toArrayBuffer(data)
      )
    );
  }

  closeStreamWrite(connId: number, streamId: number): void {
    translateErrors(() => {
      this.#endpoint.closeStreamWrite(
        this.#connectionIds.toNative(connId),
        numberToU64(streamId, "streamId")
      );
    });
  }

  resetStream(connId: number, streamId: number): void {
    translateErrors(() => {
      this.#endpoint.resetStream(
        this.#connectionIds.toNative(connId),
        numberToU64(streamId, "streamId")
      );
    });
  }

  abandonStream(connId: number, streamId: number): void {
    translateErrors(() => {
      this.#endpoint.abandonStream(...this.#settleStream(connId, streamId));
    });
  }

  streamConsumer(connId: number, streamId: number): (bytes: number) => void {
    const [nativeConn, nativeStream] = this.#settleStream(connId, streamId);
    return (bytes) => {
      translateErrors(() => {
        this.#endpoint.streamConsumed(
          nativeConn,
          nativeStream,
          numberToU64(bytes, "bytes")
        );
      });
    };
  }

  /**
   * Native IDs for settling a stream: acknowledging or abandoning its bytes.
   * Those still hold the native slot of a connection whose end this adapter
   * already drained, so a stream with events in flight resolves through its
   * settle handle once the live mapping is gone.
   */
  #settleStream(connId: number, streamId: number): [bigint, bigint] {
    const nativeStream = numberToU64(streamId, "streamId");
    try {
      return [this.#connectionIds.toNative(connId), nativeStream];
    } catch (error) {
      const handle = this.#settleHandles.get(connId, streamId);
      if (handle === undefined) {
        throw error;
      }
      return handle;
    }
  }

  connect(target: BackendConnectTarget): number {
    const native =
      target.kind === "peer"
        ? new ConnectTarget.Peer({ peerId: target.peerId })
        : new ConnectTarget.Addresses({ addresses: [...target.addresses] });
    return u64ToNumber(
      translateErrors(() => this.#endpoint.connect(native)),
      "connectId"
    );
  }

  cancelConnect(id: number): void {
    translateErrors(() => {
      this.#endpoint.cancelConnect(numberToU64(id, "connectId"));
    });
  }

  disconnect(peerId: string): void {
    translateErrors(() => {
      this.#endpoint.disconnect(peerId);
    });
  }
}

const backendFactory: Minip2pBackendFactory = {
  circuitAddress: (relayAddress, peerId) =>
    translateErrors(() => nativeCircuitAddress(relayAddress, peerId)),
  create: (config) => new ReactNativeBackend(config),
  generateHybridSecretKey: () =>
    new Uint8Array(translateErrors(() => nativeGenerateHybridSecretKey())),
  generateSecretKey: () => new Uint8Array(nativeGenerateSecretKey()),
  peerIdFromSecretKey: (secretKey) =>
    translateErrors(() => nativePeerIdFromSecretKey(toArrayBuffer(secretKey))),
};

/** High-level React Native owner for one native minip2p endpoint. */
export class Minip2p extends Minip2pBase {
  private constructor(backend: Minip2pBackend, config: Minip2pConfig) {
    super(backend, config);
  }

  /** Constructs and starts a React Native endpoint. */
  static create(config: Minip2pConfig): Minip2p {
    return new Minip2p(backendFactory.create(config), config);
  }
}

/**
 * Generates an Ed25519 secret key, encoded as a canonical libp2p
 * `PrivateKey` protobuf (68 bytes).
 */
export function generateSecretKey(): Uint8Array {
  return backendFactory.generateSecretKey();
}

/**
 * Generates a hybrid (ML-DSA-65 + Ed25519) secret key, encoded as a
 * canonical libp2p `PrivateKey` protobuf (70 bytes). Needed for
 * `pqAuthPolicy: "require"`; its peer ID is understood only by minip2p peers.
 */
export function generateHybridSecretKey(): Uint8Array {
  return backendFactory.generateHybridSecretKey();
}

/** Derives a peer ID from a secret key (a libp2p `PrivateKey` protobuf). */
export function peerIdFromSecretKey(secretKey: Bytes): string {
  return backendFactory.peerIdFromSecretKey(secretKey);
}

/** Builds a circuit multiaddress through a direct QUIC or TCP relay address. */
export function circuitAddress(relayAddress: string, peerId: string): string {
  return backendFactory.circuitAddress(relayAddress, peerId);
}

/**
 * A generated UniFFI enum: numeric members plus TypeScript's reverse mapping
 * from each number to its variant name.
 */
type NativeEnum = Readonly<Record<number, string>>;

/** An SDK enum: each variant name maps to itself. */
type SdkEnum<Name extends string> = Readonly<Record<Name, Name>>;

/** An SDK enum beside its generated counterpart. */
type EnumPair = readonly [SdkEnum<string>, NativeEnum];

/**
 * Whether an SDK enum names exactly its generated counterpart's variants,
 * each mapped to its own name.
 */
type SameVariants<Sdk, Native> = [keyof Sdk] extends [keyof Native]
  ? [keyof Native] extends [keyof Sdk]
    ? Sdk extends { readonly [Name in keyof Sdk]: Name }
      ? true
      : false
    : false
  : false;

/**
 * Returns `pairs` as given. A pair whose SDK enum (in `@minip2p/core`) and
 * generated enum name different variants fails typecheck here, so a Rust
 * variant added or renamed shows up at `pnpm rn:generate` time instead of
 * as an unknown-enum error at runtime.
 */
function checkedEnumPairs<
  const Pairs extends Readonly<Record<string, EnumPair>>,
>(
  pairs: Pairs & {
    readonly [Name in keyof Pairs]: SameVariants<
      Pairs[Name][0],
      Pairs[Name][1]
    > extends true
      ? Pairs[Name]
      : never;
  }
): Pairs {
  return pairs;
}

/** Every flat enum the native endpoint hands the SDK. */
const ENUMS = checkedEnumPairs({
  CloseOutcome: [CloseOutcome, NativeCloseOutcome],
  ConfigCapability: [ConfigCapability, NativeConfigCapability],
  DiscoverySource: [DiscoverySource, NativeDiscoverySource],
  DriverFailureKind: [DriverFailureKind, NativeDriverFailureKind],
  EndpointErrorKind: [EndpointErrorKind, NativeEndpointErrorKind],
  IdentifyFailure: [IdentifyFailure, NativeIdentifyFailure],
  MdnsFailureKind: [MdnsFailureKind, NativeMdnsFailureKind],
  NatErrorKind: [NatErrorKind, NativeNatErrorKind],
  PingFailure: [PingFailure, NativePingFailure],
  Reachability: [Reachability, NativeReachability],
});

/**
 * The SDK name of a generated enum value. UniFFI numbers flat enums while
 * the SDK uses the Rust variant names, so this goes through the generated
 * reverse mapping rather than a parallel numeric table.
 */
function sdkName<Name extends string>(
  [names, native]: readonly [SdkEnum<Name>, NativeEnum],
  value: number
): Name {
  const name = native[value];
  const isName = (candidate: string): candidate is Name =>
    Object.hasOwn(names, candidate);
  if (name === undefined || !isName(name)) {
    throw new TypeError(
      `The native endpoint returned an unknown enum ${value}`
    );
  }
  return names[name];
}

/**
 * Whether a field holds a generated flat enum: numeric literal members,
 * unlike a plain `number` (a UniFFI `u32`). `number` itself is assignable
 * to a numeric enum, so the check goes through the literals' text.
 */
type IsFlatEnum<Value> = Value extends number
  ? `${number}` extends `${Value}`
    ? false
    : true
  : false;

/**
 * The fields of a native event payload that carry a flat enum, optional or
 * not, each with the pair from `ENUMS` whose generated enum is that field's.
 */
type FlatEnumFields<Inner> = {
  readonly [
    Field in keyof Inner as IsFlatEnum<NonNullable<Inner[Field]>> extends true
      ? Field
      : never
  ]-?: (typeof ENUMS)[keyof typeof ENUMS] &
    readonly [
      SdkEnum<string>,
      NativeEnum & Readonly<Record<string, NonNullable<Inner[Field]> | string>>,
    ];
};

/**
 * Every native event with flat enum fields, keyed by tag, except
 * `EndpointClosed`, which `start` converts itself. `ENUM_FIELDS` must name
 * exactly these, so an enum field added in Rust fails typecheck until it is
 * mapped.
 */
type EnumFieldTable = {
  readonly [
    Event in NativeP2pEvent as Event extends {
      readonly inner: infer Inner;
    }
      ? keyof FlatEnumFields<Inner> extends never
        ? never
        : `${Event["tag"]}` extends "EndpointClosed"
          ? never
          : `${Event["tag"]}`
      : never
  ]: Event extends { readonly inner: infer Inner }
    ? FlatEnumFields<Inner>
    : never;
};

/** Event fields carrying a generated enum, with its SDK counterpart. */
const ENUM_FIELDS: Readonly<
  Record<string, Readonly<Record<string, EnumPair>>>
> = {
  ConnectFailed: { kind: ENUMS.NatErrorKind },
  DiscoveryProtocolViolation: { source: ENUMS.DiscoverySource },
  DriverFailed: { kind: ENUMS.DriverFailureKind },
  EndpointError: { kind: ENUMS.EndpointErrorKind },
  IdentifyFailed: { cause: ENUMS.IdentifyFailure },
  MdnsFailed: { kind: ENUMS.MdnsFailureKind },
  PeerDiscovered: { source: ENUMS.DiscoverySource },
  PeerUpdated: { source: ENUMS.DiscoverySource },
  PingFailed: { cause: ENUMS.PingFailure },
  ReachabilityChanged: {
    current: ENUMS.Reachability,
    previous: ENUMS.Reachability,
  },
} satisfies EnumFieldTable;

/**
 * Converts one native event to its SDK form. Per-chunk and per-write
 * events, and pubsub messages, convert field by field, and a field-less
 * event passes through by tag; the rest share the generic walk, plus their
 * enum fields.
 */
function normalizeEvent(
  event: NativeP2pEvent,
  connectionIds: ConnectionIdMap
): P2pEvent {
  switch (event.tag) {
    case P2pEvent_Tags.StreamData: {
      return {
        inner: {
          ...streamRef(event.inner, connectionIds),
          data: event.inner.data,
        },
        tag: event.tag,
      };
    }
    case P2pEvent_Tags.StreamWriteAccepted:
    case P2pEvent_Tags.StreamRemoteWriteClosed:
    case P2pEvent_Tags.StreamClosed: {
      return { inner: streamRef(event.inner, connectionIds), tag: event.tag };
    }
    case P2pEvent_Tags.Message: {
      return { inner: event.inner, tag: event.tag };
    }
    case P2pEvent_Tags.MdnsRecovered: {
      return { tag: event.tag };
    }
    default: {
      return normalizeGenericEvent(event, connectionIds);
    }
  }
}

/** The native identity of the stream a native stream event names. */
function nativeStreamOf(event: NativeP2pEvent): [bigint, bigint] | undefined {
  switch (event.tag) {
    case P2pEvent_Tags.StreamReady:
    case P2pEvent_Tags.StreamData:
    case P2pEvent_Tags.StreamWriteAccepted:
    case P2pEvent_Tags.StreamWriteStopped:
    case P2pEvent_Tags.StreamRemoteWriteClosed:
    case P2pEvent_Tags.StreamClosed: {
      return [event.inner.connId, event.inner.streamId];
    }
    default: {
      return undefined;
    }
  }
}

/** The public identity of the stream a native stream event names. */
function streamRef(
  inner: {
    readonly peerId: string;
    readonly connId: bigint;
    readonly streamId: bigint;
  },
  connectionIds: ConnectionIdMap
): { peerId: string; connId: number; streamId: number } {
  return {
    connId: connectionIds.toPublic(inner.connId),
    peerId: inner.peerId,
    streamId: u64ToNumber(inner.streamId, "streamId"),
  };
}

function normalizeGenericEvent(
  event: Extract<NativeP2pEvent, { readonly inner: unknown }>,
  connectionIds: ConnectionIdMap
): P2pEvent {
  const inner = normalizeBigInts(event.inner, {
    connectionIds,
    tag: event.tag,
  });
  if (inner === null || typeof inner !== "object") {
    throw new TypeError("The native endpoint returned an invalid event");
  }
  const enumFields = Object.entries(ENUM_FIELDS[event.tag] ?? {}).map(
    ([field, pair]) => {
      const value: unknown = Reflect.get(inner, field);
      if (typeof value !== "number") {
        throw new TypeError(`The native ${event.tag} has an invalid ${field}`);
      }
      return [field, sdkName(pair, value)] as const;
    }
  );
  const normalized = {
    inner: { ...inner, ...Object.fromEntries(enumFields) },
    tag: event.tag,
  } as P2pEvent;
  if (normalized.tag === P2pEvent_Tags.ConnectionClosed) {
    connectionIds.release(normalized.inner.connId);
  } else if (normalized.tag === P2pEvent_Tags.ConnectionReplaced) {
    connectionIds.release(normalized.inner.oldConnId);
  }
  return normalized;
}

function normalizeKnownPeer(peer: NativeKnownPeerInfo): KnownPeerInfo {
  return normalizeBigInts(peer) as KnownPeerInfo;
}

function normalizeIdentifyInfo(info: NativeIdentifyInfo): IdentifyInfo {
  return normalizeBigInts(info) as IdentifyInfo;
}

function normalizeReservation(
  reservation: NativeRelayReservationInfo
): RelayReservationInfo {
  return normalizeBigInts(reservation) as RelayReservationInfo;
}

/** Event fields carrying a native connection ID. */
const CONNECTION_ID_KEYS: ReadonlySet<string> = new Set([
  "connId",
  "oldConnId",
  "newConnId",
]);

/** The endpoint's connection map and the native event a value belongs to. */
interface EventIds {
  readonly connectionIds: ConnectionIdMap;
  readonly tag: string;
}

/**
 * Converts native `bigint` fields to numbers. Connection ID fields of an
 * event go through the endpoint's connection map; every other `u64` keeps the
 * checked conversion.
 */
function normalizeBigInts(
  value: unknown,
  event?: EventIds,
  key?: string
): unknown {
  if (typeof value === "bigint") {
    if (key === "errorCode" || key === "code") {
      return value;
    }
    if (key === undefined || !CONNECTION_ID_KEYS.has(key) || !event) {
      return u64ToNumber(value, "native u64");
    }
    return event.connectionIds.toPublicInEvent(event.tag, key, value);
  }
  if (value instanceof ArrayBuffer) {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => normalizeBigInts(item, event));
  }
  if (value !== null && typeof value === "object") {
    return Object.fromEntries(
      Object.entries(value).map(([itemKey, item]) => [
        itemKey,
        normalizeBigInts(item, event, itemKey),
      ])
    );
  }
  return value;
}

/** The resolved config with its map and limit literals in UniFFI form. */
function nativeEndpointConfig(
  config: BackendEndpointConfig
): NativeEndpointConfig {
  return {
    ...config,
    inboundStreamLimits: new Map(Object.entries(config.inboundStreamLimits)),
    limits: config.limits && nativeLimits(config.limits),
    pqAuthPolicy:
      config.pqAuthPolicy && NATIVE_PQ_AUTH_POLICIES[config.pqAuthPolicy],
    pqKexPolicy:
      config.pqKexPolicy && NATIVE_PQ_KEX_POLICIES[config.pqKexPolicy],
  };
}

const NATIVE_PQ_KEX_POLICIES = {
  classical: PqKexPolicy.Classical,
  prefer: PqKexPolicy.Prefer,
  require: PqKexPolicy.Require,
} as const satisfies Record<Minip2pPqKexPolicy, PqKexPolicy>;

const NATIVE_PQ_AUTH_POLICIES = {
  prefer: PqAuthPolicy.Prefer,
  require: PqAuthPolicy.Require,
} as const satisfies Record<Minip2pPqAuthPolicy, PqAuthPolicy>;

function nativeLimits({
  quic,
  tcp,
  ...rest
}: BackendLimits): NativeLimitsOptions {
  return {
    ...rest,
    quic: quic && {
      ...quic,
      congestionController:
        quic.congestionController &&
        NATIVE_CONGESTION_CONTROLLERS[quic.congestionController],
      connectionReceiveWindow: nativeWindow(quic.connectionReceiveWindow),
    },
    tcp: tcp && {
      ...tcp,
      handshakeTimeoutMs: nativeTimeout(tcp.handshakeTimeoutMs),
      sendStallTimeoutMs: nativeTimeout(tcp.sendStallTimeoutMs),
    },
  };
}

const NATIVE_CONGESTION_CONTROLLERS = {
  bbr: CongestionController.Bbr,
  cubic: CongestionController.Cubic,
  newReno: CongestionController.NewReno,
} as const satisfies Record<Minip2pCongestionController, CongestionController>;

function nativeWindow(
  window: bigint | "unlimited" | undefined
): WindowLimit | undefined {
  if (window === undefined) {
    return undefined;
  }
  return window === "unlimited"
    ? WindowLimit.Unlimited.new()
    : WindowLimit.Bounded.new({ bytes: window });
}

function nativeTimeout(
  timeout: bigint | "never" | undefined
): TimeoutLimit | undefined {
  if (timeout === undefined) {
    return undefined;
  }
  return timeout === "never"
    ? TimeoutLimit.Never.new()
    : TimeoutLimit.AfterMs.new({ ms: timeout });
}

/**
 * The `ArrayBuffer` UniFFI lowers. Lowering copies the bytes into a Rust
 * buffer before the call returns, so a view covering its whole
 * `ArrayBuffer` is passed as is; any other view is copied once.
 */
function toArrayBuffer(value: Bytes): ArrayBuffer {
  if (value instanceof ArrayBuffer) {
    return value;
  }
  if (
    value.buffer instanceof ArrayBuffer &&
    value.byteOffset === 0 &&
    value.byteLength === value.buffer.byteLength
  ) {
    return value.buffer;
  }
  return new Uint8Array(value).buffer;
}

function numberToU64(value: number, name: string): bigint {
  assertSafeUnsignedInteger(value, name);
  return BigInt(value);
}

function assertSafeUnsignedInteger(value: number, name: string): void {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new RangeError(`${name} must be a non-negative safe integer`);
  }
}

/** Rethrows a generated `FfiError` as its typed SDK error, if it has one. */
function translateErrors<T>(operation: () => T): T {
  try {
    return operation();
  } catch (error) {
    throw typedFfiError(nativeErrorFields(error)) ?? error;
  }
}

/**
 * Reads a generated `FfiError`'s tag and inner fields. An `InvalidConfig`
 * capability is a numeric UniFFI enum, so it goes through the generated
 * reverse mapping to its variant name, as event enums do.
 */
function nativeErrorFields(error: unknown): NativeErrorFields {
  if (typeof error !== "object" || error === null) {
    return {};
  }
  const tag: unknown = Reflect.get(error, "tag");
  const inner: unknown = Reflect.get(error, "inner");
  const field = (key: string): unknown =>
    typeof inner === "object" && inner !== null
      ? Reflect.get(inner, key)
      : undefined;
  const detail = field("detail");
  const capability = field("capability");
  return {
    capability:
      typeof capability === "number"
        ? NativeConfigCapability[capability]
        : undefined,
    detail: typeof detail === "string" ? detail : undefined,
    tag: typeof tag === "string" ? tag : undefined,
  };
}
