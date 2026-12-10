import {
  EnvironmentId,
  ORCHESTRATION_V2_WS_METHODS,
  SEALED_SHELL_VERSION,
  type OrchestrationV2ShellSnapshot,
  type OrchestrationV2ShellStreamItem,
  type SealedShellEnvelopeHeader,
  type SealedShellKeyBundle,
  SealedShellSlotId,
} from "@t3tools/contracts";
import { describe, expect, it } from "@effect/vitest";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as PubSub from "effect/PubSub";
import * as Queue from "effect/Queue";
import * as Ref from "effect/Ref";
import * as Stream from "effect/Stream";
import * as SubscriptionRef from "effect/SubscriptionRef";
import * as TestClock from "effect/testing/TestClock";

import {
  AVAILABLE_CONNECTION_STATE,
  ConnectionBlockedError,
  PrimaryConnectionTarget,
  type PreparedConnection,
  type SupervisorConnectionState,
} from "../connection/model.ts";
import * as EnvironmentSupervisor from "../connection/supervisor.ts";
import * as Persistence from "../platform/persistence.ts";
import type { WsRpcProtocolClient } from "../rpc/protocol.ts";
import type * as RpcSession from "../rpc/session.ts";
import { v2ShellSnapshot, v2ThreadShell } from "./orchestrationV2TestFixtures.ts";
import * as SealedShellSync from "./sealedShellSync.ts";
import { makeEnvironmentShellState } from "./shell.ts";
import * as ShellSnapshotLoader from "./shellSnapshotHttp.ts";

const MAC_ENV_ID = EnvironmentId.make("env-mac");
const PC_ENV_ID = EnvironmentId.make("env-pc");

const MAC_TARGET = new PrimaryConnectionTarget({
  environmentId: MAC_ENV_ID,
  label: "MacBook",
  httpBaseUrl: "https://mac.example.test",
  wsBaseUrl: "wss://mac.example.test",
});

const MAC_PREPARED: PreparedConnection = {
  environmentId: MAC_ENV_ID,
  label: "MacBook",
  httpBaseUrl: MAC_TARGET.httpBaseUrl,
  socketUrl: MAC_TARGET.wsBaseUrl,
  httpAuthorization: null,
  target: MAC_TARGET,
  descriptor: {
    environmentId: MAC_ENV_ID,
    label: "MacBook",
    platform: { os: "darwin", arch: "arm64" },
    serverVersion: "0.1.15",
    databaseMigration: 90,
    capabilities: {
      repositoryIdentity: true,
      shellThreadFamilies: true,
      shellOlderSettled: true,
      sealedShellSync: true,
    },
  },
};

const MAC_KEY_BUNDLE: SealedShellKeyBundle = {
  version: SEALED_SHELL_VERSION,
  environmentId: MAC_ENV_ID,
  environmentPublicKey: "-----BEGIN PUBLIC KEY-----\nTEST\n-----END PUBLIC KEY-----",
  databaseEpoch: "epoch-1",
  keyId: "key-v1",
  key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
};

const MAC_ROTATED_BUNDLE: SealedShellKeyBundle = {
  ...MAC_KEY_BUNDLE,
  keyId: "key-v2",
  key: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
};

const makeSnapshot = (
  sequence: number,
  settledAt: DateTime.Utc | null,
): OrchestrationV2ShellSnapshot => ({
  ...v2ShellSnapshot,
  snapshotSequence: sequence,
  threads: [
    {
      ...v2ThreadShell,
      settledOverride: settledAt === null ? null : "settled",
      settledAt,
    },
  ],
});

const makeHeader = (sequence: number): SealedShellEnvelopeHeader => ({
  version: SEALED_SHELL_VERSION,
  slotId: SealedShellSlotId.make("a".repeat(64)),
  environmentPublicKey: MAC_KEY_BUNDLE.environmentPublicKey,
  databaseEpoch: MAC_KEY_BUNDLE.databaseEpoch,
  snapshotSequence: sequence,
  serverVersion: "0.1.15",
  databaseMigration: 90,
  omitIdleSubagents: true,
  omitOlderSettled: true,
  exportedAt: 1_700_000_000_000,
  expiresAt: 1_700_604_800_000,
});

function makeSession(events: Queue.Queue<OrchestrationV2ShellStreamItem>): RpcSession.RpcSession {
  const client = {
    [ORCHESTRATION_V2_WS_METHODS.subscribeShell]: () => Stream.fromQueue(events),
  } as unknown as WsRpcProtocolClient;
  return {
    client,
    initialConfig: Effect.succeed({
      shellResumeCompletionMarker: true,
      shellThreadFamilies: true,
      shellOlderSettled: true,
      environment: MAC_PREPARED.descriptor,
    } as never),
    subscribeServerConfig: (input = {}) => client.subscribeServerConfig(input),
    ready: Effect.void,
    probe: Effect.void,
    inboundFrames: Effect.succeed(0),
    awaitingReply: Effect.succeed(false),
    closed: Effect.never,
  };
}

const makeCacheStore = (input: {
  readonly cached?: Persistence.CachedShellSnapshot;
  readonly savedOrigins: Array<Persistence.ShellCacheOrigin | undefined>;
}) =>
  Persistence.EnvironmentCacheStore.of({
    loadShell: () => Effect.succeed(Option.fromUndefinedOr(input.cached)),
    saveShell: (_environmentId, _snapshot, origin) =>
      Effect.sync(() => {
        input.savedOrigins.push(origin);
      }),
    loadThread: () => Effect.succeedNone,
    saveThread: () => Effect.void,
    removeThread: () => Effect.void,
    loadServerConfig: () => Effect.succeedNone,
    saveServerConfig: () => Effect.void,
    loadVcsRefs: () => Effect.succeedNone,
    saveVcsRefs: () => Effect.void,
    removeVcsRefs: () => Effect.void,
    clearVcsRefs: () => Effect.void,
    clear: () => Effect.void,
  });

describe("sealedShellSync integration with makeEnvironmentShellState", () => {
  it.effect(
    "refreshes an offline environment's cached shell when an online carrier becomes available without marking it live",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const settledAt = DateTime.makeUnsafe("2026-12-10T10:05:00.000Z");
          const initialCached = makeSnapshot(10, null);
          const relayedSnapshot = makeSnapshot(14, settledAt);
          const savedOrigins: Array<Persistence.ShellCacheOrigin | undefined> = [];
          const carrierPubSub = yield* PubSub.unbounded<EnvironmentId>();
          const pullCalls = yield* Ref.make(0);
          const carrierReady = yield* Ref.make(false);

          const supervisorState = yield* SubscriptionRef.make<SupervisorConnectionState>({
            ...AVAILABLE_CONNECTION_STATE,
            phase: "backoff",
            desired: true,
            attempt: 1,
            retryAt: 60_000,
          });
          const supervisor = EnvironmentSupervisor.EnvironmentSupervisor.of({
            target: MAC_TARGET,
            state: supervisorState,
            session: yield* SubscriptionRef.make(Option.none<RpcSession.RpcSession>()),
            prepared: yield* SubscriptionRef.make(Option.none<PreparedConnection>()),
            connect: Effect.void,
            disconnect: Effect.void,
            retryNow: Effect.void,
          });

          const sealedSync = SealedShellSync.SealedShellSync.of({
            fetchKeyBundle: () => Effect.succeedNone,
            depositFromLiveSource: () =>
              Effect.succeed({ depositedCarriers: 0, keyRotated: false }),
            pullForOfflineSource: ({ afterSequence }) =>
              Effect.gen(function* () {
                yield* Ref.update(pullCalls, (count) => count + 1);
                if (!(yield* Ref.get(carrierReady))) return Option.none();
                if (afterSequence !== undefined && afterSequence >= 14) return Option.none();
                return Option.some({
                  snapshot: relayedSnapshot,
                  header: makeHeader(14),
                  carrierEnvironmentId: PC_ENV_ID,
                });
              }),
            carrierAvailable: Stream.fromPubSub(carrierPubSub),
          });

          const state = yield* makeEnvironmentShellState().pipe(
            Effect.provideService(EnvironmentSupervisor.EnvironmentSupervisor, supervisor),
            Effect.provideService(
              Persistence.EnvironmentCacheStore,
              makeCacheStore({
                cached: {
                  ...initialCached,
                  origin: {
                    serverVersion: "0.1.15",
                    databaseMigration: 90,
                    omitIdleSubagents: true,
                    omitOlderSettled: true,
                    snapshotAt: 1_699_999_000_000,
                    sealedSync: MAC_KEY_BUNDLE,
                  },
                },
                savedOrigins,
              }),
            ),
            Effect.provideService(ShellSnapshotLoader.ShellSnapshotLoader, {
              load: () => Effect.succeedNone,
            }),
            Effect.provideService(SealedShellSync.SealedShellSync, sealedSync),
          );

          // Initially cached at sequence 10 (unsettled) because PC carrier isn't connected yet.
          yield* TestClock.adjust("100 millis");
          const before = yield* SubscriptionRef.get(state);
          expect(before.status).toBe("cached");
          expect(Option.getOrNull(before.snapshot)?.snapshotSequence).toBe(10);
          expect(Option.getOrNull(before.snapshot)?.threads[0]?.settledOverride).toBeNull();

          // PC carrier connects; offline Mac shell pulls sequence 14 (settled) while staying cached.
          yield* Ref.set(carrierReady, true);
          yield* PubSub.publish(carrierPubSub, PC_ENV_ID);
          const updated = yield* SubscriptionRef.changes(state).pipe(
            Stream.filter((next) => Option.getOrNull(next.snapshot)?.snapshotSequence === 14),
            Stream.runHead,
            Effect.map(Option.getOrThrow),
          );
          expect(updated.status).toBe("cached");
          expect(Option.getOrNull(updated.snapshot)?.threads[0]?.settledOverride).toBe("settled");

          // Persisted cache retains the sealedSync key bundle for future offline sessions.
          yield* TestClock.adjust("600 millis");
          expect(savedOrigins.at(-1)?.sealedSync?.keyId).toBe("key-v1");
          expect(yield* Ref.get(pullCalls)).toBeGreaterThanOrEqual(2);
        }),
      ),
  );

  it.effect("wipes sealedSync key and skips carrier pulls when authentication is blocked", () =>
    Effect.scoped(
      Effect.gen(function* () {
        const savedOrigins: Array<Persistence.ShellCacheOrigin | undefined> = [];
        const carrierPubSub = yield* PubSub.unbounded<EnvironmentId>();
        const pullCalls = yield* Ref.make(0);

        const supervisorState = yield* SubscriptionRef.make<SupervisorConnectionState>({
          ...AVAILABLE_CONNECTION_STATE,
          phase: "blocked",
          desired: true,
          lastFailure: new ConnectionBlockedError({
            reason: "authentication",
            detail: "Session revoked",
          }),
        });
        const supervisor = EnvironmentSupervisor.EnvironmentSupervisor.of({
          target: MAC_TARGET,
          state: supervisorState,
          session: yield* SubscriptionRef.make(Option.none<RpcSession.RpcSession>()),
          prepared: yield* SubscriptionRef.make(Option.none<PreparedConnection>()),
          connect: Effect.void,
          disconnect: Effect.void,
          retryNow: Effect.void,
        });

        const sealedSync = SealedShellSync.SealedShellSync.of({
          fetchKeyBundle: () => Effect.succeedNone,
          depositFromLiveSource: () => Effect.succeed({ depositedCarriers: 0, keyRotated: false }),
          pullForOfflineSource: () =>
            Ref.update(pullCalls, (count) => count + 1).pipe(Effect.as(Option.none())),
          carrierAvailable: Stream.fromPubSub(carrierPubSub),
        });

        yield* makeEnvironmentShellState().pipe(
          Effect.provideService(EnvironmentSupervisor.EnvironmentSupervisor, supervisor),
          Effect.provideService(
            Persistence.EnvironmentCacheStore,
            makeCacheStore({
              cached: {
                ...makeSnapshot(10, null),
                origin: {
                  serverVersion: "0.1.15",
                  databaseMigration: 90,
                  omitIdleSubagents: true,
                  omitOlderSettled: true,
                  snapshotAt: 1_699_999_000_000,
                  sealedSync: MAC_KEY_BUNDLE,
                },
              },
              savedOrigins,
            }),
          ),
          Effect.provideService(ShellSnapshotLoader.ShellSnapshotLoader, {
            load: () => Effect.succeedNone,
          }),
          Effect.provideService(SealedShellSync.SealedShellSync, sealedSync),
        );

        yield* PubSub.publish(carrierPubSub, PC_ENV_ID);
        yield* TestClock.adjust("600 millis");
        expect(yield* Ref.get(pullCalls)).toBe(0);
        expect(savedOrigins.length).toBeGreaterThan(0);
        expect(savedOrigins.at(-1)?.sealedSync).toBeUndefined();
      }),
    ),
  );

  it.effect(
    "fetches key bundle when live, deposits to carriers, and refreshes key bundle on rotation",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const events = yield* Queue.unbounded<OrchestrationV2ShellStreamItem>();
          const savedOrigins: Array<Persistence.ShellCacheOrigin | undefined> = [];
          const carrierPubSub = yield* PubSub.unbounded<EnvironmentId>();
          const fetchedKeys = yield* Ref.make(0);
          const deposits = yield* Ref.make<Array<number>>([]);

          const supervisor = EnvironmentSupervisor.EnvironmentSupervisor.of({
            target: MAC_TARGET,
            state: yield* SubscriptionRef.make(AVAILABLE_CONNECTION_STATE),
            session: yield* SubscriptionRef.make(Option.some(makeSession(events))),
            prepared: yield* SubscriptionRef.make(Option.some(MAC_PREPARED)),
            connect: Effect.void,
            disconnect: Effect.void,
            retryNow: Effect.void,
          });

          const sealedSync = SealedShellSync.SealedShellSync.of({
            fetchKeyBundle: () =>
              Ref.updateAndGet(fetchedKeys, (count) => count + 1).pipe(
                Effect.map((count) =>
                  Option.some(count === 1 ? MAC_KEY_BUNDLE : MAC_ROTATED_BUNDLE),
                ),
              ),
            depositFromLiveSource: ({ snapshotSequence }) =>
              Ref.update(deposits, (list) => [...list, snapshotSequence]).pipe(
                Effect.as({
                  depositedCarriers: 1,
                  keyRotated: snapshotSequence === 2,
                }),
              ),
            pullForOfflineSource: () => Effect.succeedNone,
            carrierAvailable: Stream.fromPubSub(carrierPubSub),
          });

          const state = yield* makeEnvironmentShellState().pipe(
            Effect.provideService(EnvironmentSupervisor.EnvironmentSupervisor, supervisor),
            Effect.provideService(
              Persistence.EnvironmentCacheStore,
              makeCacheStore({ savedOrigins }),
            ),
            Effect.provideService(ShellSnapshotLoader.ShellSnapshotLoader, {
              load: () => Effect.succeedNone,
            }),
            Effect.provideService(SealedShellSync.SealedShellSync, sealedSync),
          );

          yield* Queue.offer(events, { kind: "snapshot", snapshot: makeSnapshot(1, null) });
          yield* Queue.offer(events, { kind: "synchronized" });
          yield* SubscriptionRef.changes(state).pipe(
            Stream.filter((next) => next.status === "live"),
            Stream.runHead,
          );
          yield* TestClock.adjust("600 millis");

          expect(yield* Ref.get(deposits)).toEqual([1]);
          expect(savedOrigins.at(-1)?.sealedSync?.keyId).toBe("key-v1");

          // Subsequent sequence triggers debounced deposit and refreshes key when server rotated it.
          yield* Queue.offer(events, {
            kind: "snapshot",
            snapshot: makeSnapshot(2, DateTime.makeUnsafe("2026-12-10T10:10:00.000Z")),
          });
          yield* SubscriptionRef.changes(state).pipe(
            Stream.filter((next) => Option.getOrNull(next.snapshot)?.snapshotSequence === 2),
            Stream.runHead,
          );
          yield* TestClock.adjust("2 seconds");

          expect(yield* Ref.get(deposits)).toEqual([1, 2]);
          expect(yield* Ref.get(fetchedKeys)).toBe(2);
          yield* TestClock.adjust("11 seconds");
          expect(savedOrigins.at(-1)?.sealedSync?.keyId).toBe("key-v2");
        }),
      ),
  );
});
