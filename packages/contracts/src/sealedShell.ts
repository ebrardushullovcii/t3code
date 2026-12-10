import * as Schema from "effect/Schema";

import { EnvironmentId, TrimmedNonEmptyString } from "./baseSchemas.ts";

export const SEALED_SHELL_VERSION = 1 as const;
export const SEALED_SHELL_JWS_TYP = "t3-sealed-shell+jws" as const;
/** Upper bound on base64url ciphertext payload carried by a peer server (fits inside 1 MiB API body limit). */
export const SEALED_SHELL_MAX_CIPHERTEXT_BYTES = 900_000;
/** Sealed envelopes expire automatically if the source stops publishing. */
export const SEALED_SHELL_DEFAULT_TTL_MS = 7 * 24 * 60 * 60 * 1000;

export const SealedShellSlotId = Schema.String.check(Schema.isPattern(/^[0-9a-f]{64}$/)).pipe(
  Schema.brand("SealedShellSlotId"),
);
export type SealedShellSlotId = typeof SealedShellSlotId.Type;

/**
 * Key material a source environment grants to its authenticated read clients so they can
 * fetch and decrypt newer sealed shell snapshots from another online environment when the
 * source is unreachable. Rotates on session or device revocation.
 */
export const SealedShellKeyBundle = Schema.Struct({
  version: Schema.Literal(SEALED_SHELL_VERSION),
  environmentId: EnvironmentId,
  /** Source environment's Ed25519 SPKI PEM public key. */
  environmentPublicKey: TrimmedNonEmptyString,
  /** Database epoch so a recreated database never loses to an older higher sequence. */
  databaseEpoch: TrimmedNonEmptyString,
  /** Random identifier rotated on revocation; changes the carrier lookup slot. */
  keyId: TrimmedNonEmptyString,
  /** 32-byte XChaCha20-Poly1305 symmetric key encoded as base64url. */
  key: TrimmedNonEmptyString,
});
export type SealedShellKeyBundle = typeof SealedShellKeyBundle.Type;

/**
 * Cleartext routing and anti-rollback header carried by a peer server.
 * Omits environmentId and keyId so an unauthorized carrier caller cannot probe by environment;
 * both are bound into the AEAD associated data and encrypted payload.
 */
export const SealedShellEnvelopeHeader = Schema.Struct({
  version: Schema.Literal(SEALED_SHELL_VERSION),
  slotId: SealedShellSlotId,
  environmentPublicKey: TrimmedNonEmptyString,
  databaseEpoch: TrimmedNonEmptyString,
  snapshotSequence: Schema.Int.check(Schema.isGreaterThanOrEqualTo(0)),
  serverVersion: TrimmedNonEmptyString,
  databaseMigration: Schema.NullOr(Schema.Int),
  omitIdleSubagents: Schema.Boolean,
  omitOlderSettled: Schema.Boolean,
  exportedAt: Schema.Int,
  expiresAt: Schema.Int,
});
export type SealedShellEnvelopeHeader = typeof SealedShellEnvelopeHeader.Type;

export const SealedShellEnvelope = Schema.Struct({
  header: SealedShellEnvelopeHeader,
  /** 24-byte XChaCha20-Poly1305 nonce encoded as base64url. */
  nonce: TrimmedNonEmptyString,
  /** Base64url XChaCha20-Poly1305 ciphertext + Poly1305 tag over UTF-8 JSON payload. */
  ciphertext: Schema.String.check(
    Schema.isNonEmpty(),
    Schema.isMaxLength(SEALED_SHELL_MAX_CIPHERTEXT_BYTES),
  ),
  /** Compact Ed25519 JWS signed by the source environment over `{ header, nonce, ciphertextSha256 }`. */
  signature: TrimmedNonEmptyString,
});
export type SealedShellEnvelope = typeof SealedShellEnvelope.Type;

export const SealedShellPutResult = Schema.Struct({
  stored: Schema.Boolean,
  snapshotSequence: Schema.Int.check(Schema.isGreaterThanOrEqualTo(0)),
});
export type SealedShellPutResult = typeof SealedShellPutResult.Type;

export const SealedShellRelayLookupResult = Schema.Union([
  Schema.Struct({
    kind: Schema.Literal("envelope"),
    envelope: SealedShellEnvelope,
  }),
  Schema.Struct({
    kind: Schema.Literal("not_modified"),
  }),
  Schema.Struct({
    kind: Schema.Literal("not_found"),
  }),
]);
export type SealedShellRelayLookupResult = typeof SealedShellRelayLookupResult.Type;
