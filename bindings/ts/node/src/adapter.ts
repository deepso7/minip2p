/* oxlint-disable func-style, no-use-before-define -- Hoisted helpers keep the public entry points first. */

import { Minip2pBase } from "@minip2p/core";
import type { Bytes, Minip2pConfig } from "@minip2p/core";
import { resolveEndpointConfig } from "@minip2p/core/backend";
import type { Minip2pBackend } from "@minip2p/core/backend";
import { SerdeBackend, typedNativeCall } from "@minip2p/core/serde-backend";

import { nativeBinding } from "./native.js";

function nodeBackend(config: Minip2pConfig): Minip2pBackend {
  const endpoint = typedNativeCall(
    () =>
      new nativeBinding.NodeEndpoint(
        toUint8Array(config.secretKey),
        resolveEndpointConfig(config)
      )
  );
  return new SerdeBackend(endpoint, {
    circuitAddress,
    schedule: (task) => {
      setImmediate(task);
    },
  });
}

/** High-level Node.js owner for one native minip2p endpoint. */
export class Minip2p extends Minip2pBase {
  private constructor(backend: Minip2pBackend, config: Minip2pConfig) {
    super(backend, config);
  }

  /** Constructs and starts a Node.js endpoint. */
  static create(config: Minip2pConfig): Minip2p {
    return new Minip2p(nodeBackend(config), config);
  }
}

/**
 * Generates an Ed25519 secret key, encoded as a canonical libp2p
 * `PrivateKey` protobuf (68 bytes).
 */
export function generateSecretKey(): Uint8Array {
  return nativeBinding.generateSecretKey();
}

/**
 * Generates a hybrid (ML-DSA-65 + Ed25519) secret key, encoded as a
 * canonical libp2p `PrivateKey` protobuf (70 bytes). Needed for
 * `pqAuthPolicy: "require"`; its peer ID is understood only by minip2p peers.
 */
export function generateHybridSecretKey(): Uint8Array {
  return typedNativeCall(() => nativeBinding.generateHybridSecretKey());
}

/** Derives a peer ID from a secret key (a libp2p `PrivateKey` protobuf). */
export function peerIdFromSecretKey(secretKey: Bytes): string {
  return typedNativeCall(() =>
    nativeBinding.peerIdFromSecretKey(toUint8Array(secretKey))
  );
}

/** Builds a circuit multiaddress through a direct relay address. */
export function circuitAddress(relayAddress: string, peerId: string): string {
  return typedNativeCall(() =>
    nativeBinding.circuitAddress(relayAddress, peerId)
  );
}

/** A view napi-rs can read; the addon copies it before the call returns. */
function toUint8Array(value: Bytes): Uint8Array {
  return value instanceof Uint8Array ? value : new Uint8Array(value);
}
