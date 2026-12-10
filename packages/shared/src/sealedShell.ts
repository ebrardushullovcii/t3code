import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import { ed25519 } from "@noble/curves/ed25519";
import { sha256 } from "@noble/hashes/sha2";
import {
  SEALED_SHELL_JWS_TYP,
  SEALED_SHELL_MAX_CIPHERTEXT_BYTES,
  SEALED_SHELL_VERSION,
  type EnvironmentId,
  type SealedShellEnvelope,
  type SealedShellEnvelopeHeader,
  type SealedShellKeyBundle,
  SealedShellSlotId,
} from "@t3tools/contracts";
import * as Base64 from "effect/encoding/Base64";
import * as Base64Url from "effect/encoding/Base64Url";
import * as Hex from "effect/encoding/Hex";
import * as Option from "effect/Option";
import * as Result from "effect/Result";
import * as Schema from "effect/Schema";

import { stableStringify } from "./relaySigning.ts";

export const SEALED_SHELL_KEY_BYTES = 32;
export const SEALED_SHELL_NONCE_BYTES = 24;
const POLY1305_TAG_BYTES = 16;
const MAX_CLOCK_SKEW_MS = 5 * 60_000;

// RFC 8410 Ed25519 SubjectPublicKeyInfo DER header before the 32-byte raw key.
const ED25519_SPKI_PREFIX = new Uint8Array([
  0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
]);

const textEncoder = new TextEncoder();

const JwsHeaderSchema = Schema.fromJsonString(
  Schema.Struct({
    alg: Schema.Literal("EdDSA"),
    typ: Schema.Literal(SEALED_SHELL_JWS_TYP),
  }),
);
const decodeJwsHeader = Schema.decodeUnknownOption(JwsHeaderSchema);

export function normalizeEd25519Pem(pem: string): string {
  return pem.replace(/\\n/gu, "\n").trim();
}

export function extractEd25519PublicKeyBytes(spkiPem: string): Uint8Array | null {
  const normalized = normalizeEd25519Pem(spkiPem);
  const match =
    /^-----BEGIN PUBLIC KEY-----\s*([A-Za-z0-9+/=\s]+?)\s*-----END PUBLIC KEY-----$/u.exec(
      normalized,
    );
  if (match === null || match[1] === undefined) return null;
  const decoded = Base64.decode(match[1].replace(/\s+/gu, ""));
  if (Result.isFailure(decoded)) return null;
  const der = decoded.success;
  if (der.length !== ED25519_SPKI_PREFIX.length + 32) return null;
  for (let index = 0; index < ED25519_SPKI_PREFIX.length; index += 1) {
    if (der[index] !== ED25519_SPKI_PREFIX[index]) return null;
  }
  return der.subarray(ED25519_SPKI_PREFIX.length);
}

export function computeSealedShellSlotId(input: {
  readonly environmentPublicKey: string;
  readonly environmentId: EnvironmentId;
  readonly keyId: string;
}): SealedShellSlotId {
  const digest = sha256(
    textEncoder.encode(
      `t3-sealed-shell-slot-v1\0${normalizeEd25519Pem(input.environmentPublicKey)}\0${input.environmentId}\0${input.keyId}`,
    ),
  );
  return SealedShellSlotId.make(Hex.encode(digest));
}

function sealedShellAad(input: {
  readonly environmentId: EnvironmentId;
  readonly keyId: string;
  readonly header: SealedShellEnvelopeHeader;
}): Uint8Array {
  return textEncoder.encode(
    stableStringify({
      domain: "t3-sealed-shell-aad-v1",
      environmentId: input.environmentId,
      keyId: input.keyId,
      header: input.header,
    }),
  );
}

export function sealedShellSignaturePayload(input: {
  readonly header: SealedShellEnvelopeHeader;
  readonly nonce: string;
  readonly ciphertext: string;
}): Readonly<Record<string, unknown>> {
  return {
    header: input.header,
    nonce: input.nonce,
    ciphertextSha256: Base64Url.encode(sha256(textEncoder.encode(input.ciphertext))),
  };
}

export function encryptSealedShellPayload(input: {
  readonly keyBundle: SealedShellKeyBundle;
  readonly header: SealedShellEnvelopeHeader;
  readonly plaintext: Uint8Array;
  readonly nonce: Uint8Array;
}): { readonly nonce: string; readonly ciphertext: string } {
  const decodedKey = Base64Url.decode(input.keyBundle.key);
  if (Result.isFailure(decodedKey) || decodedKey.success.length !== SEALED_SHELL_KEY_BYTES) {
    throw new Error("Sealed shell symmetric key must be 32 base64url-encoded bytes.");
  }
  if (input.nonce.length !== SEALED_SHELL_NONCE_BYTES) {
    throw new Error("Sealed shell nonce must be 24 bytes.");
  }
  const aad = sealedShellAad({
    environmentId: input.keyBundle.environmentId,
    keyId: input.keyBundle.keyId,
    header: input.header,
  });
  const sealed = xchacha20poly1305(decodedKey.success, input.nonce, aad).encrypt(input.plaintext);
  return {
    nonce: Base64Url.encode(input.nonce),
    ciphertext: Base64Url.encode(sealed),
  };
}

export type SealedShellVerificationFailureReason =
  | "unsupported_version"
  | "ciphertext_too_large"
  | "invalid_timestamps"
  | "expired"
  | "slot_mismatch"
  | "public_key_mismatch"
  | "invalid_public_key"
  | "invalid_nonce"
  | "invalid_ciphertext"
  | "invalid_signature"
  | "payload_mismatch"
  | "invalid_key"
  | "decrypt_failed";

export type SealedShellVerifyResult =
  | { readonly ok: true }
  | { readonly ok: false; readonly reason: SealedShellVerificationFailureReason };

export function verifySealedShellEnvelope(
  envelope: SealedShellEnvelope,
  options?: {
    readonly expectedSlotId?: SealedShellSlotId;
    readonly expectedPublicKey?: string;
    readonly nowMs?: number;
  },
): SealedShellVerifyResult {
  const { header, nonce, ciphertext, signature } = envelope;
  if (header.version !== SEALED_SHELL_VERSION) {
    return { ok: false, reason: "unsupported_version" };
  }
  if (ciphertext.length === 0 || ciphertext.length > SEALED_SHELL_MAX_CIPHERTEXT_BYTES) {
    return { ok: false, reason: "ciphertext_too_large" };
  }
  if (header.expiresAt < header.exportedAt) {
    return { ok: false, reason: "invalid_timestamps" };
  }
  if (options?.nowMs !== undefined) {
    if (options.nowMs > header.expiresAt) {
      return { ok: false, reason: "expired" };
    }
    if (header.exportedAt > options.nowMs + MAX_CLOCK_SKEW_MS) {
      return { ok: false, reason: "invalid_timestamps" };
    }
  }
  if (options?.expectedSlotId !== undefined && header.slotId !== options.expectedSlotId) {
    return { ok: false, reason: "slot_mismatch" };
  }
  if (
    options?.expectedPublicKey !== undefined &&
    normalizeEd25519Pem(header.environmentPublicKey) !==
      normalizeEd25519Pem(options.expectedPublicKey)
  ) {
    return { ok: false, reason: "public_key_mismatch" };
  }

  const publicKeyBytes = extractEd25519PublicKeyBytes(header.environmentPublicKey);
  if (publicKeyBytes === null) {
    return { ok: false, reason: "invalid_public_key" };
  }

  const nonceBytes = Base64Url.decode(nonce);
  if (Result.isFailure(nonceBytes) || nonceBytes.success.length !== SEALED_SHELL_NONCE_BYTES) {
    return { ok: false, reason: "invalid_nonce" };
  }

  const ciphertextBytes = Base64Url.decode(ciphertext);
  if (Result.isFailure(ciphertextBytes) || ciphertextBytes.success.length < POLY1305_TAG_BYTES) {
    return { ok: false, reason: "invalid_ciphertext" };
  }

  const parts = signature.split(".");
  if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
    return { ok: false, reason: "invalid_signature" };
  }

  const jwsHeaderRaw = Base64Url.decodeString(parts[0]);
  if (Result.isFailure(jwsHeaderRaw) || Option.isNone(decodeJwsHeader(jwsHeaderRaw.success))) {
    return { ok: false, reason: "invalid_signature" };
  }

  const sigBytes = Base64Url.decode(parts[2]);
  if (Result.isFailure(sigBytes) || sigBytes.success.length !== 64) {
    return { ok: false, reason: "invalid_signature" };
  }

  const signingInput = textEncoder.encode(`${parts[0]}.${parts[1]}`);
  let signatureValid = false;
  try {
    signatureValid = ed25519.verify(sigBytes.success, signingInput, publicKeyBytes);
  } catch {
    signatureValid = false;
  }
  if (!signatureValid) {
    return { ok: false, reason: "invalid_signature" };
  }

  const payloadRaw = Base64Url.decodeString(parts[1]);
  if (Result.isFailure(payloadRaw)) {
    return { ok: false, reason: "payload_mismatch" };
  }
  let signedPayload: unknown;
  try {
    signedPayload = JSON.parse(payloadRaw.success);
  } catch {
    return { ok: false, reason: "payload_mismatch" };
  }
  const expectedPayload = sealedShellSignaturePayload({ header, nonce, ciphertext });
  if (stableStringify(signedPayload) !== stableStringify(expectedPayload)) {
    return { ok: false, reason: "payload_mismatch" };
  }

  return { ok: true };
}

export type SealedShellOpenResult =
  | { readonly ok: true; readonly plaintext: Uint8Array }
  | { readonly ok: false; readonly reason: SealedShellVerificationFailureReason };

export function openSealedShellEnvelope(
  envelope: SealedShellEnvelope,
  keyBundle: SealedShellKeyBundle,
  options?: { readonly nowMs?: number },
): SealedShellOpenResult {
  const expectedSlotId = computeSealedShellSlotId(keyBundle);
  const verified = verifySealedShellEnvelope(envelope, {
    expectedSlotId,
    expectedPublicKey: keyBundle.environmentPublicKey,
    ...(options?.nowMs === undefined ? {} : { nowMs: options.nowMs }),
  });
  if (!verified.ok) {
    return verified;
  }

  const keyBytes = Base64Url.decode(keyBundle.key);
  if (Result.isFailure(keyBytes) || keyBytes.success.length !== SEALED_SHELL_KEY_BYTES) {
    return { ok: false, reason: "invalid_key" };
  }
  const nonceBytes = Base64Url.decode(envelope.nonce);
  if (Result.isFailure(nonceBytes) || nonceBytes.success.length !== SEALED_SHELL_NONCE_BYTES) {
    return { ok: false, reason: "invalid_nonce" };
  }
  const ciphertextBytes = Base64Url.decode(envelope.ciphertext);
  if (Result.isFailure(ciphertextBytes)) {
    return { ok: false, reason: "invalid_ciphertext" };
  }

  const aad = sealedShellAad({
    environmentId: keyBundle.environmentId,
    keyId: keyBundle.keyId,
    header: envelope.header,
  });
  try {
    const plaintext = xchacha20poly1305(keyBytes.success, nonceBytes.success, aad).decrypt(
      ciphertextBytes.success,
    );
    return { ok: true, plaintext };
  } catch {
    return { ok: false, reason: "decrypt_failed" };
  }
}
