import * as NodeCrypto from "@effect/platform-node/NodeCrypto";
import {
  EnvironmentId,
  SEALED_SHELL_JWS_TYP,
  SEALED_SHELL_VERSION,
  type SealedShellEnvelope,
  type SealedShellEnvelopeHeader,
  type SealedShellKeyBundle,
} from "@t3tools/contracts";
import { describe, expect, it } from "@effect/vitest";
import * as Effect from "effect/Effect";
import * as Base64Url from "effect/encoding/Base64Url";
import * as Jwk from "effect/jose/Jwk";
import * as Redacted from "effect/Redacted";

import { signRelayJwt } from "./relayJwt.ts";
import {
  SEALED_SHELL_KEY_BYTES,
  SEALED_SHELL_NONCE_BYTES,
  computeSealedShellSlotId,
  encryptSealedShellPayload,
  extractEd25519PublicKeyBytes,
  openSealedShellEnvelope,
  sealedShellSignaturePayload,
  verifySealedShellEnvelope,
} from "./sealedShell.ts";

const makeEd25519PemPair = Effect.gen(function* () {
  const pair = yield* Jwk.generateKeyPair({ algorithm: "EdDSA" });
  const privateKey = Redacted.value(
    yield* Jwk.importPrivate(pair.privateKey, "EdDSA").pipe(
      Effect.flatMap((key) => Jwk.exportPkcs8(key, { format: "pem" })),
    ),
  );
  const publicKey = yield* Jwk.importPublic(pair.publicKey, "EdDSA").pipe(
    Effect.flatMap((key) => Jwk.exportSpki(key, { format: "pem" })),
  );
  return { privateKey, publicKey };
}).pipe(Effect.orDie);

const makeEnvelope = Effect.fn("test.makeSealedEnvelope")(function* (input?: {
  readonly keyId?: string;
  readonly snapshotSequence?: number;
  readonly exportedAt?: number;
  readonly expiresAt?: number;
  readonly plaintext?: string;
}) {
  const pair = yield* makeEd25519PemPair;
  const environmentId = EnvironmentId.make("env-mac");
  const key = Base64Url.encode(new Uint8Array(SEALED_SHELL_KEY_BYTES).fill(7));
  const keyBundle: SealedShellKeyBundle = {
    version: SEALED_SHELL_VERSION,
    environmentId,
    environmentPublicKey: pair.publicKey,
    databaseEpoch: "db-epoch-1",
    keyId: input?.keyId ?? "key-v1",
    key,
  };
  const header: SealedShellEnvelopeHeader = {
    version: SEALED_SHELL_VERSION,
    slotId: computeSealedShellSlotId(keyBundle),
    environmentPublicKey: pair.publicKey,
    databaseEpoch: keyBundle.databaseEpoch,
    snapshotSequence: input?.snapshotSequence ?? 42,
    serverVersion: "0.1.15",
    databaseMigration: 90,
    omitIdleSubagents: true,
    omitOlderSettled: true,
    exportedAt: input?.exportedAt ?? 1_700_000_000_000,
    expiresAt: input?.expiresAt ?? 1_700_604_800_000,
  };
  const nonce = new Uint8Array(SEALED_SHELL_NONCE_BYTES).fill(3);
  const encrypted = encryptSealedShellPayload({
    keyBundle,
    header,
    plaintext: new TextEncoder().encode(input?.plaintext ?? '{"settled":true}'),
    nonce,
  });
  const signature = yield* signRelayJwt({
    privateKey: pair.privateKey,
    typ: SEALED_SHELL_JWS_TYP,
    payload: sealedShellSignaturePayload({
      header,
      nonce: encrypted.nonce,
      ciphertext: encrypted.ciphertext,
    }),
  });
  const envelope: SealedShellEnvelope = {
    header,
    nonce: encrypted.nonce,
    ciphertext: encrypted.ciphertext,
    signature,
  };
  return { pair, keyBundle, envelope };
});

describe("sealedShell", () => {
  it.effect("seals, verifies, and opens an envelope with EnvironmentSigningKey JWS", () =>
    Effect.gen(function* () {
      const { keyBundle, envelope } = yield* makeEnvelope({
        plaintext: '{"thread":"settled-on-mac"}',
      });

      expect(extractEd25519PublicKeyBytes(keyBundle.environmentPublicKey)?.length).toBe(32);
      expect(
        verifySealedShellEnvelope(envelope, {
          expectedSlotId: computeSealedShellSlotId(keyBundle),
          expectedPublicKey: keyBundle.environmentPublicKey,
          nowMs: 1_700_000_010_000,
        }),
      ).toEqual({ ok: true });

      const opened = openSealedShellEnvelope(envelope, keyBundle, {
        nowMs: 1_700_000_010_000,
      });
      expect(opened.ok).toBe(true);
      if (opened.ok) {
        expect(new TextDecoder().decode(opened.plaintext)).toBe('{"thread":"settled-on-mac"}');
      }
    }).pipe(Effect.provide(NodeCrypto.layer)),
  );

  it.effect("rejects tampered header, ciphertext, expired envelopes, and rotated keys", () =>
    Effect.gen(function* () {
      const { keyBundle, envelope } = yield* makeEnvelope();
      const otherPair = yield* makeEd25519PemPair;

      expect(
        verifySealedShellEnvelope(
          { ...envelope, header: { ...envelope.header, snapshotSequence: 999 } },
          { nowMs: 1_700_000_010_000 },
        ),
      ).toEqual({ ok: false, reason: "payload_mismatch" });

      expect(
        verifySealedShellEnvelope(
          { ...envelope, ciphertext: `${envelope.ciphertext.slice(0, -2)}AA` },
          { nowMs: 1_700_000_010_000 },
        ),
      ).toEqual({ ok: false, reason: "payload_mismatch" });

      expect(
        verifySealedShellEnvelope(envelope, {
          nowMs: envelope.header.expiresAt + 1,
        }),
      ).toEqual({ ok: false, reason: "expired" });

      expect(
        verifySealedShellEnvelope(envelope, {
          expectedPublicKey: otherPair.publicKey,
          nowMs: 1_700_000_010_000,
        }),
      ).toEqual({ ok: false, reason: "public_key_mismatch" });

      // Rotating keyId changes slotId and blocks old readers from opening the envelope.
      const rotatedBundle: SealedShellKeyBundle = {
        ...keyBundle,
        keyId: "key-v2",
        key: Base64Url.encode(new Uint8Array(SEALED_SHELL_KEY_BYTES).fill(9)),
      };
      expect(computeSealedShellSlotId(rotatedBundle)).not.toBe(computeSealedShellSlotId(keyBundle));
      expect(
        openSealedShellEnvelope(envelope, rotatedBundle, { nowMs: 1_700_000_010_000 }),
      ).toEqual({ ok: false, reason: "slot_mismatch" });

      // Even with a matching slotId, the wrong symmetric key fails AEAD authentication.
      const wrongKeyBundle: SealedShellKeyBundle = {
        ...keyBundle,
        key: Base64Url.encode(new Uint8Array(SEALED_SHELL_KEY_BYTES).fill(9)),
      };
      expect(
        openSealedShellEnvelope(envelope, wrongKeyBundle, { nowMs: 1_700_000_010_000 }),
      ).toEqual({ ok: false, reason: "decrypt_failed" });
    }).pipe(Effect.provide(NodeCrypto.layer)),
  );
});
