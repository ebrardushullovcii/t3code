import {
  EnvironmentId,
  OrchestrationV2ShellSnapshotJson,
  SEALED_SHELL_DEFAULT_TTL_MS,
  SEALED_SHELL_JWS_TYP,
  SEALED_SHELL_MAX_CIPHERTEXT_BYTES,
  SEALED_SHELL_VERSION,
  SealedShellEnvelope,
  type SealedShellEnvelopeHeader,
  type SealedShellKeyBundle,
  type SealedShellPutResult,
  type SealedShellRelayLookupResult,
  type SealedShellSlotId,
  type OrchestrationV2ShellSnapshot,
} from "@t3tools/contracts";
import * as HostProcess from "@t3tools/shared/HostProcess";
import { writeFileStringAtomically } from "@t3tools/shared/atomicWrite";
import * as NodeSqliteClient from "@t3tools/shared/nodeSqliteClient";
import {
  SEALED_SHELL_KEY_BYTES,
  SEALED_SHELL_NONCE_BYTES,
  computeSealedShellSlotId,
  encryptSealedShellPayload,
  normalizeEd25519Pem,
  sealedShellSignaturePayload,
  verifySealedShellEnvelope,
} from "@t3tools/shared/sealedShell";
import * as Clock from "effect/Clock";
import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import * as SecureRandom from "effect/crypto/SecureRandom";
import * as Effect from "effect/Effect";
import * as Base64Url from "effect/encoding/Base64Url";
import * as FileSystem from "effect/FileSystem";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Path from "effect/Path";
import * as Schema from "effect/Schema";
import * as Semaphore from "effect/Semaphore";
import * as SqlClient from "effect/sql/SqlClient";

import * as ServerSecretStore from "../auth/ServerSecretStore.ts";
import * as EnvironmentKeys from "../cloud/environmentKeys.ts";
import * as ServerConfig from "../config.ts";
import * as ServerEnvironment from "../environment/ServerEnvironment.ts";

const SEALED_SHELL_KEY_SECRET = "sealed-shell-sync-key";
const DATABASE_EPOCH_PROJECTION_PREFIX = "sealed-shell-database-epoch:";
const RELAY_STORAGE_DIR = "sealed-shell-relay";
const MAX_RELAYED_SLOTS = 64;

const StoredSealedKey = Schema.Struct({
  keyId: Schema.String.check(Schema.isNonEmpty()),
  key: Schema.String.check(Schema.isNonEmpty()),
});
type StoredSealedKey = typeof StoredSealedKey.Type;

const StoredSealedKeyJson = Schema.fromJsonString(StoredSealedKey);
const decodeStoredSealedKey = Schema.decodeUnknownEffect(StoredSealedKeyJson);
const encodeStoredSealedKey = Schema.encodeEffect(StoredSealedKeyJson);

const SealedShellEnvelopeJson = Schema.fromJsonString(SealedShellEnvelope);
const decodeEnvelopeJson = Schema.decodeUnknownEffect(SealedShellEnvelopeJson);
const encodeEnvelopeJson = Schema.encodeEffect(SealedShellEnvelopeJson);

export const SealedShellPlaintextPayload = Schema.Struct({
  environmentId: EnvironmentId,
  snapshot: OrchestrationV2ShellSnapshotJson,
});
const encodePlaintextPayload = Schema.encodeEffect(
  Schema.fromJsonString(SealedShellPlaintextPayload),
);

export class SealedShellTooLargeError extends Schema.TaggedError<SealedShellTooLargeError>()(
  "SealedShellTooLargeError",
  {
    byteLength: Schema.Int,
    maxBytes: Schema.Int,
  },
) {
  override get message(): string {
    return `Sealed shell snapshot (${this.byteLength} bytes) exceeds limit (${this.maxBytes} bytes).`;
  }
}

export class SealedShellInvalidError extends Schema.TaggedError<SealedShellInvalidError>()(
  "SealedShellInvalidError",
  {
    reason: Schema.String,
  },
) {
  override get message(): string {
    return `Invalid sealed shell envelope (${this.reason}).`;
  }
}

export class SealedShellPersistenceError extends Schema.TaggedError<SealedShellPersistenceError>()(
  "SealedShellPersistenceError",
  {
    operation: Schema.String,
    cause: Schema.Defect(),
  },
) {
  override get message(): string {
    return `Sealed shell ${this.operation} failed.`;
  }
}

export type SealedShellServiceError =
  | SealedShellTooLargeError
  | SealedShellInvalidError
  | SealedShellPersistenceError;

export class SealedShellService extends Context.Service<
  SealedShellService,
  {
    readonly getKeyBundle: Effect.Effect<SealedShellKeyBundle, SealedShellPersistenceError>;
    readonly rotateKey: Effect.Effect<SealedShellKeyBundle, SealedShellPersistenceError>;
    readonly sealSnapshot: (input: {
      readonly snapshot: OrchestrationV2ShellSnapshot;
      readonly omitIdleSubagents: boolean;
      readonly omitOlderSettled: boolean;
    }) => Effect.Effect<
      SealedShellEnvelope,
      SealedShellTooLargeError | SealedShellPersistenceError
    >;
    readonly putRelayedEnvelope: (input: {
      readonly slotId: SealedShellSlotId;
      readonly envelope: SealedShellEnvelope;
    }) => Effect.Effect<
      SealedShellPutResult,
      SealedShellInvalidError | SealedShellPersistenceError
    >;
    readonly getRelayedEnvelope: (input: {
      readonly slotId: SealedShellSlotId;
      readonly afterSequence?: number;
      readonly databaseEpoch?: string;
    }) => Effect.Effect<SealedShellRelayLookupResult, SealedShellPersistenceError>;
  }
>()("t3/orchestration-v2/SealedShellService") {}

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export const layer = Layer.effect(
  SealedShellService,
  Effect.gen(function* () {
    const config = yield* ServerConfig.ServerConfig;
    const secrets = yield* ServerSecretStore.ServerSecretStore;
    const signingKey = yield* EnvironmentKeys.EnvironmentSigningKey;
    const serverEnvironment = yield* ServerEnvironment.ServerEnvironment;
    const sql = yield* SqlClient.SqlClient;
    const fs = yield* FileSystem.FileSystem;
    const path = yield* Path.Path;
    const platform = yield* HostProcess.Platform;
    const random = yield* SecureRandom.SecureRandom;

    const relayDir = path.join(config.stateDir, RELAY_STORAGE_DIR);
    const keyLock = yield* Semaphore.make(1);
    const relayLock = yield* Semaphore.make(1);

    let cachedKey: StoredSealedKey | undefined;
    let cachedDatabaseEpoch: string | undefined;
    let relayHydrated = false;
    const relayed = new Map<SealedShellSlotId, SealedShellEnvelope>();

    const getOrCreateDatabaseEpoch = Effect.fn("SealedShellService.getOrCreateDatabaseEpoch")(
      function* () {
        if (cachedDatabaseEpoch !== undefined) return cachedDatabaseEpoch;
        const readEpoch = sql<{ readonly projection_name: string }>`
          SELECT projection_name
          FROM orchestration_v2_projection_metadata
          WHERE projection_name LIKE ${`${DATABASE_EPOCH_PROJECTION_PREFIX}%`}
          ORDER BY projection_name ASC
          LIMIT 1
        `.pipe(
          NodeSqliteClient.readOnly,
          Effect.map((rows) => {
            const name = rows[0]?.projection_name;
            return name === undefined ? null : name.slice(DATABASE_EPOCH_PROJECTION_PREFIX.length);
          }),
          Effect.mapError(
            (cause) => new SealedShellPersistenceError({ operation: "read-database-epoch", cause }),
          ),
        );

        const existing = yield* readEpoch;
        if (existing !== null && existing.length > 0) {
          cachedDatabaseEpoch = existing;
          return existing;
        }

        const generated = yield* random.uuidV4();
        const nowIso = DateTime.formatIso(yield* DateTime.now);
        yield* sql`
          INSERT OR IGNORE INTO orchestration_v2_projection_metadata (
            projection_name,
            schema_version,
            last_sequence,
            updated_at
          )
          VALUES (
            ${`${DATABASE_EPOCH_PROJECTION_PREFIX}${generated}`},
            1,
            0,
            ${nowIso}
          )
        `.pipe(
          Effect.mapError(
            (cause) =>
              new SealedShellPersistenceError({ operation: "write-database-epoch", cause }),
          ),
        );
        const winner = (yield* readEpoch) ?? generated;
        cachedDatabaseEpoch = winner;
        return winner;
      },
    );

    const generateStoredKey = Effect.gen(function* () {
      const keyId = yield* random.uuidV4();
      const rawKey = yield* random.randomBytes(SEALED_SHELL_KEY_BYTES);
      return {
        keyId,
        key: Base64Url.encode(rawKey),
      } satisfies StoredSealedKey;
    });

    const readStoredKey = secrets.get(SEALED_SHELL_KEY_SECRET).pipe(
      Effect.mapError((cause) => new SealedShellPersistenceError({ operation: "read-key", cause })),
      Effect.flatMap(
        Option.match({
          onNone: () => Effect.succeedNone,
          onSome: (bytes) =>
            decodeStoredSealedKey(textDecoder.decode(bytes)).pipe(
              Effect.asSome,
              Effect.catch(() => Effect.succeedNone),
            ),
        }),
      ),
    );

    const saveStoredKey = (stored: StoredSealedKey) =>
      encodeStoredSealedKey(stored).pipe(
        Effect.flatMap((json) => secrets.set(SEALED_SHELL_KEY_SECRET, textEncoder.encode(json))),
        Effect.mapError(
          (cause) => new SealedShellPersistenceError({ operation: "save-key", cause }),
        ),
      );

    const getOrCreateStoredKey = keyLock.withPermit(
      Effect.gen(function* () {
        if (cachedKey !== undefined) return cachedKey;
        const existing = yield* readStoredKey;
        if (Option.isSome(existing)) {
          cachedKey = existing.value;
          return existing.value;
        }
        const created = yield* generateStoredKey;
        yield* saveStoredKey(created);
        cachedKey = created;
        return created;
      }),
    );

    const buildKeyBundle = Effect.fn("SealedShellService.buildKeyBundle")(function* (
      stored: StoredSealedKey,
    ) {
      const descriptor = yield* serverEnvironment.getDescriptor;
      const databaseEpoch = yield* getOrCreateDatabaseEpoch();
      return {
        version: SEALED_SHELL_VERSION,
        environmentId: descriptor.environmentId,
        environmentPublicKey: normalizeEd25519Pem(signingKey.publicKey),
        databaseEpoch,
        keyId: stored.keyId,
        key: stored.key,
      } satisfies SealedShellKeyBundle;
    });

    const slotFilePath = (slotId: SealedShellSlotId) => path.join(relayDir, `${slotId}.json`);

    const removeSlotFile = (slotId: SealedShellSlotId) =>
      fs.remove(slotFilePath(slotId)).pipe(
        Effect.catchIf(
          (error) => error.reason._tag === "NotFound",
          () => Effect.void,
        ),
        Effect.ignore({ log: true }),
      );

    const hydrateRelayedLocked = Effect.gen(function* () {
      if (relayHydrated) return;
      relayHydrated = true;
      const entries = yield* fs.readDirectory(relayDir).pipe(
        Effect.catchIf(
          (error) => error.reason._tag === "NotFound",
          () => Effect.succeed<Array<string>>([]),
        ),
        Effect.mapError(
          (cause) => new SealedShellPersistenceError({ operation: "list-relayed", cause }),
        ),
      );
      const nowMs = yield* Clock.currentTimeMillis;
      for (const fileName of entries) {
        if (!fileName.endsWith(".json")) continue;
        const filePath = path.join(relayDir, fileName);
        const raw = yield* fs
          .readFileString(filePath)
          .pipe(Effect.orElseSucceed((): string | null => null));
        if (raw === null) continue;
        const parsed = yield* decodeEnvelopeJson(raw).pipe(
          Effect.orElseSucceed((): SealedShellEnvelope | null => null),
        );
        if (
          parsed === null ||
          `${parsed.header.slotId}.json` !== fileName ||
          !verifySealedShellEnvelope(parsed, {
            expectedSlotId: parsed.header.slotId,
            nowMs,
          }).ok
        ) {
          yield* fs.remove(filePath).pipe(Effect.ignore({ log: true }));
          continue;
        }
        relayed.set(parsed.header.slotId, parsed);
      }
    });

    const pruneExpiredLocked = Effect.fn("SealedShellService.pruneExpiredLocked")(function* (
      nowMs: number,
    ) {
      for (const [slotId, envelope] of relayed) {
        if (nowMs > envelope.header.expiresAt) {
          relayed.delete(slotId);
          yield* removeSlotFile(slotId);
        }
      }
    });

    const getKeyBundle = getOrCreateStoredKey.pipe(Effect.flatMap(buildKeyBundle));

    const rotateKey = keyLock
      .withPermit(
        Effect.gen(function* () {
          const next = yield* generateStoredKey;
          yield* saveStoredKey(next);
          cachedKey = next;
          return next;
        }),
      )
      .pipe(Effect.flatMap(buildKeyBundle));

    const sealSnapshot: SealedShellService["Service"]["sealSnapshot"] = Effect.fn(
      "SealedShellService.sealSnapshot",
    )(function* (input) {
      const descriptor = yield* serverEnvironment.getDescriptor;
      const keyBundle = yield* getKeyBundle;
      const exportedAt = yield* Clock.currentTimeMillis;
      const expiresAt = exportedAt + SEALED_SHELL_DEFAULT_TTL_MS;
      const header: SealedShellEnvelopeHeader = {
        version: SEALED_SHELL_VERSION,
        slotId: computeSealedShellSlotId(keyBundle),
        environmentPublicKey: keyBundle.environmentPublicKey,
        databaseEpoch: keyBundle.databaseEpoch,
        snapshotSequence: input.snapshot.snapshotSequence,
        serverVersion: descriptor.serverVersion,
        databaseMigration: descriptor.databaseMigration ?? null,
        omitIdleSubagents: input.omitIdleSubagents,
        omitOlderSettled: input.omitOlderSettled,
        exportedAt,
        expiresAt,
      };
      const plaintextJson = yield* encodePlaintextPayload({
        environmentId: descriptor.environmentId,
        snapshot: input.snapshot,
      }).pipe(
        Effect.mapError(
          (cause) => new SealedShellPersistenceError({ operation: "encode-snapshot", cause }),
        ),
      );
      const nonce = yield* random.randomBytes(SEALED_SHELL_NONCE_BYTES);
      const encrypted = encryptSealedShellPayload({
        keyBundle,
        header,
        plaintext: textEncoder.encode(plaintextJson),
        nonce,
      });
      if (encrypted.ciphertext.length > SEALED_SHELL_MAX_CIPHERTEXT_BYTES) {
        return yield* new SealedShellTooLargeError({
          byteLength: encrypted.ciphertext.length,
          maxBytes: SEALED_SHELL_MAX_CIPHERTEXT_BYTES,
        });
      }
      const signature = yield* signingKey
        .sign({
          typ: SEALED_SHELL_JWS_TYP,
          payload: sealedShellSignaturePayload({
            header,
            nonce: encrypted.nonce,
            ciphertext: encrypted.ciphertext,
          }),
        })
        .pipe(
          Effect.mapError(
            (cause) => new SealedShellPersistenceError({ operation: "sign-envelope", cause }),
          ),
        );
      return {
        header,
        nonce: encrypted.nonce,
        ciphertext: encrypted.ciphertext,
        signature,
      } satisfies SealedShellEnvelope;
    });

    const putRelayedEnvelope: SealedShellService["Service"]["putRelayedEnvelope"] = Effect.fn(
      "SealedShellService.putRelayedEnvelope",
    )(function* ({ slotId, envelope }) {
      const nowMs = yield* Clock.currentTimeMillis;
      if (envelope.header.slotId !== slotId) {
        return yield* new SealedShellInvalidError({ reason: "slot_mismatch" });
      }
      if (
        normalizeEd25519Pem(envelope.header.environmentPublicKey) ===
        normalizeEd25519Pem(signingKey.publicKey)
      ) {
        return yield* new SealedShellInvalidError({ reason: "self_relay_not_allowed" });
      }
      const verified = verifySealedShellEnvelope(envelope, {
        expectedSlotId: slotId,
        nowMs,
      });
      if (!verified.ok) {
        return yield* new SealedShellInvalidError({ reason: verified.reason });
      }

      return yield* relayLock.withPermit(
        Effect.gen(function* () {
          yield* hydrateRelayedLocked;
          yield* pruneExpiredLocked(nowMs);

          const existing = relayed.get(slotId);
          if (existing !== undefined) {
            if (
              normalizeEd25519Pem(existing.header.environmentPublicKey) !==
              normalizeEd25519Pem(envelope.header.environmentPublicKey)
            ) {
              return yield* new SealedShellInvalidError({ reason: "slot_owner_mismatch" });
            }
            if (
              existing.header.databaseEpoch === envelope.header.databaseEpoch &&
              existing.header.snapshotSequence >= envelope.header.snapshotSequence
            ) {
              return {
                stored: false,
                snapshotSequence: existing.header.snapshotSequence,
              } satisfies SealedShellPutResult;
            }
            if (
              existing.header.databaseEpoch !== envelope.header.databaseEpoch &&
              existing.header.exportedAt >= envelope.header.exportedAt
            ) {
              return {
                stored: false,
                snapshotSequence: existing.header.snapshotSequence,
              } satisfies SealedShellPutResult;
            }
          }

          if (!relayed.has(slotId) && relayed.size >= MAX_RELAYED_SLOTS) {
            let oldestSlot: SealedShellSlotId | undefined;
            let oldestExportedAt = Number.POSITIVE_INFINITY;
            for (const [candidateSlot, candidateEnvelope] of relayed) {
              if (candidateEnvelope.header.exportedAt < oldestExportedAt) {
                oldestExportedAt = candidateEnvelope.header.exportedAt;
                oldestSlot = candidateSlot;
              }
            }
            if (oldestSlot !== undefined) {
              relayed.delete(oldestSlot);
              yield* removeSlotFile(oldestSlot);
            }
          }

          const encoded = yield* encodeEnvelopeJson(envelope).pipe(
            Effect.mapError(
              (cause) => new SealedShellPersistenceError({ operation: "encode-relayed", cause }),
            ),
          );
          yield* writeFileStringAtomically({
            filePath: slotFilePath(slotId),
            contents: encoded,
          }).pipe(
            Effect.provideService(FileSystem.FileSystem, fs),
            Effect.provideService(Path.Path, path),
            Effect.provideService(HostProcess.Platform, platform),
            Effect.mapError(
              (cause) => new SealedShellPersistenceError({ operation: "write-relayed", cause }),
            ),
          );
          relayed.set(slotId, envelope);
          return {
            stored: true,
            snapshotSequence: envelope.header.snapshotSequence,
          } satisfies SealedShellPutResult;
        }),
      );
    });

    const getRelayedEnvelope: SealedShellService["Service"]["getRelayedEnvelope"] = Effect.fn(
      "SealedShellService.getRelayedEnvelope",
    )(function* ({ slotId, afterSequence, databaseEpoch }) {
      const nowMs = yield* Clock.currentTimeMillis;
      return yield* relayLock.withPermit(
        Effect.gen(function* () {
          yield* hydrateRelayedLocked;
          const existing = relayed.get(slotId);
          if (existing === undefined) {
            return { kind: "not_found" } satisfies SealedShellRelayLookupResult;
          }
          if (nowMs > existing.header.expiresAt) {
            relayed.delete(slotId);
            yield* removeSlotFile(slotId);
            return { kind: "not_found" } satisfies SealedShellRelayLookupResult;
          }
          if (
            databaseEpoch !== undefined &&
            databaseEpoch === existing.header.databaseEpoch &&
            afterSequence !== undefined &&
            afterSequence >= existing.header.snapshotSequence
          ) {
            return { kind: "not_modified" } satisfies SealedShellRelayLookupResult;
          }
          return {
            kind: "envelope",
            envelope: existing,
          } satisfies SealedShellRelayLookupResult;
        }),
      );
    });

    return SealedShellService.of({
      getKeyBundle,
      rotateKey,
      sealSnapshot,
      putRelayedEnvelope,
      getRelayedEnvelope,
    });
  }),
);
