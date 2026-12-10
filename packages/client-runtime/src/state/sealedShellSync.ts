import {
  EnvironmentId,
  OrchestrationV2ShellSnapshotJson,
  type OrchestrationV2ShellSnapshot,
  type SealedShellEnvelope,
  type SealedShellEnvelopeHeader,
  type SealedShellKeyBundle,
  type SealedShellPutResult,
  type SealedShellRelayLookupResult,
  type SealedShellSlotId,
} from "@t3tools/contracts";
import { computeSealedShellSlotId, openSealedShellEnvelope } from "@t3tools/shared/sealedShell";
import * as Clock from "effect/Clock";
import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Fiber from "effect/Fiber";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as PubSub from "effect/PubSub";
import * as Schema from "effect/Schema";
import * as Scope from "effect/Scope";
import * as Stream from "effect/Stream";
import * as SubscriptionRef from "effect/SubscriptionRef";
import { HttpClient } from "effect/http";

import * as RemoteEnvironmentAuthorization from "../authorization/service.ts";
import type { PreparedConnection } from "../connection/model.ts";
import * as EnvironmentRegistry from "../connection/registry.ts";
import * as EnvironmentSupervisor from "../connection/supervisor.ts";
import * as ManagedRelay from "../relay/managedRelay.ts";
import {
  executeAuthenticatedEnvironmentHttpRequest,
  withOrchestrationProtocolHeader,
} from "./environmentHttpAuth.ts";

const DEFAULT_SEALED_SHELL_TIMEOUT_MS = 10_000;
const MAX_DEPOSIT_CARRIERS = 2;

const SealedShellPlaintextPayload = Schema.fromJsonString(
  Schema.Struct({
    environmentId: EnvironmentId,
    snapshot: OrchestrationV2ShellSnapshotJson,
  }),
);
const decodeSealedShellPlaintext = Schema.decodeUnknownOption(SealedShellPlaintextPayload);
const textDecoder = new TextDecoder();

export interface PulledSealedShell {
  readonly snapshot: OrchestrationV2ShellSnapshot;
  readonly header: SealedShellEnvelopeHeader;
  readonly carrierEnvironmentId: EnvironmentId;
}

export interface SealedShellDepositResult {
  readonly depositedCarriers: number;
  readonly keyRotated: boolean;
}

export class SealedShellSync extends Context.Service<
  SealedShellSync,
  {
    readonly fetchKeyBundle: (
      prepared: PreparedConnection,
    ) => Effect.Effect<Option.Option<SealedShellKeyBundle>>;
    readonly depositFromLiveSource: (input: {
      readonly sourceEnvironmentId: EnvironmentId;
      readonly prepared: PreparedConnection;
      readonly keyBundle: SealedShellKeyBundle;
      readonly snapshotSequence: number;
      readonly omitIdleSubagents: boolean;
      readonly omitOlderSettled: boolean;
    }) => Effect.Effect<SealedShellDepositResult>;
    readonly pullForOfflineSource: (input: {
      readonly sourceEnvironmentId: EnvironmentId;
      readonly keyBundle: SealedShellKeyBundle;
      readonly afterSequence?: number;
    }) => Effect.Effect<Option.Option<PulledSealedShell>>;
    readonly carrierAvailable: Stream.Stream<EnvironmentId>;
  }
>()("@t3tools/client-runtime/state/sealedShellSync") {}

function carrierPriority(prepared: PreparedConnection): number {
  const alwaysOn = prepared.descriptor?.alwaysOn;
  if (alwaysOn === true) return 0;
  if (alwaysOn === undefined) return 1;
  return 2;
}

export const layer: Layer.Layer<
  SealedShellSync,
  never,
  EnvironmentRegistry.EnvironmentRegistry | HttpClient.HttpClient
> = Layer.effect(
  SealedShellSync,
  Effect.gen(function* () {
    const registry = yield* EnvironmentRegistry.EnvironmentRegistry;
    const httpClient = yield* HttpClient.HttpClient;
    const signer = yield* Effect.serviceOption(ManagedRelay.ManagedRelayDpopSigner);
    const remoteAuthorization = yield* Effect.serviceOption(
      RemoteEnvironmentAuthorization.RemoteEnvironmentAuthorization,
    );

    const carrierEvents = yield* PubSub.unbounded<EnvironmentId>();
    const watchedCarriers = new Map<EnvironmentId, Fiber.Fiber<void>>();
    const watchScope = yield* Scope.Scope;

    // Track per-environment transitions to connected so offline shells wake when a carrier comes up.
    const watchEnvironment = Effect.fn("SealedShellSync.watchEnvironment")(function* (
      environmentId: EnvironmentId,
    ) {
      if (watchedCarriers.has(environmentId)) return;
      let wasConnected = false;
      const fiber = yield* registry
        .followStream(
          environmentId,
          Stream.unwrap(
            EnvironmentSupervisor.EnvironmentSupervisor.pipe(
              Effect.map((supervisor) => SubscriptionRef.changes(supervisor.state)),
            ),
          ),
        )
        .pipe(
          Stream.runForEach((state) => {
            const isConnected = state.phase === "connected";
            const becameConnected = isConnected && !wasConnected;
            wasConnected = isConnected;
            return becameConnected
              ? PubSub.publish(carrierEvents, environmentId).pipe(Effect.asVoid)
              : Effect.void;
          }),
          Effect.forkIn(watchScope),
        );
      watchedCarriers.set(environmentId, fiber);
    });

    yield* SubscriptionRef.changes(registry.entries).pipe(
      Stream.runForEach((entries) =>
        Effect.gen(function* () {
          for (const [environmentId, fiber] of watchedCarriers) {
            if (!entries.has(environmentId)) {
              watchedCarriers.delete(environmentId);
              yield* Fiber.interrupt(fiber);
            }
          }
          for (const environmentId of entries.keys()) {
            yield* watchEnvironment(environmentId);
          }
        }),
      ),
      Effect.forkScoped,
    );

    const initialEntries = yield* SubscriptionRef.get(registry.entries);
    for (const environmentId of initialEntries.keys()) {
      yield* watchEnvironment(environmentId);
    }

    const depositedSequences = new Map<string, number>();

    const listOnlineCarriers = Effect.fn("SealedShellSync.listOnlineCarriers")(function* (
      excludeEnvironmentId: EnvironmentId,
    ) {
      const entries = yield* SubscriptionRef.get(registry.entries);
      const candidates: Array<{
        readonly environmentId: EnvironmentId;
        readonly prepared: PreparedConnection;
      }> = [];
      for (const [environmentId, entry] of entries) {
        if (environmentId === excludeEnvironmentId || !entry.enabled) continue;
        const info = yield* registry
          .run(
            environmentId,
            EnvironmentSupervisor.EnvironmentSupervisor.pipe(
              Effect.flatMap((supervisor) =>
                Effect.all({
                  state: SubscriptionRef.get(supervisor.state),
                  prepared: SubscriptionRef.get(supervisor.prepared),
                }),
              ),
            ),
          )
          .pipe(Effect.option);
        if (Option.isNone(info)) continue;
        const { state, prepared } = info.value;
        if (
          state.phase !== "connected" ||
          Option.isNone(prepared) ||
          prepared.value.descriptor?.capabilities.sealedShellSync !== true
        ) {
          continue;
        }
        candidates.push({ environmentId, prepared: prepared.value });
      }
      candidates.sort((left, right) => {
        const priorityDiff = carrierPriority(left.prepared) - carrierPriority(right.prepared);
        return priorityDiff !== 0
          ? priorityDiff
          : left.environmentId.localeCompare(right.environmentId);
      });
      return candidates;
    });

    const fetchKeyBundle = Effect.fn("SealedShellSync.fetchKeyBundle")(function* (
      prepared: PreparedConnection,
    ) {
      if (prepared.descriptor?.capabilities.sealedShellSync !== true) {
        return Option.none<SealedShellKeyBundle>();
      }
      return yield* executeAuthenticatedEnvironmentHttpRequest({
        prepared,
        signer,
        remoteAuthorization,
        group: "orchestration",
        method: "GET",
        url: (urls) => urls.sealedShellKey(),
        timeoutMs: DEFAULT_SEALED_SHELL_TIMEOUT_MS,
        request: ({ client, headers }) => client.sealedShellKey({ headers }),
      }).pipe(
        Effect.provideService(HttpClient.HttpClient, httpClient),
        Effect.map(Option.some<SealedShellKeyBundle>),
        Effect.catchCause(() => Effect.succeed(Option.none<SealedShellKeyBundle>())),
      );
    });

    const fetchSealedEnvelope = (
      prepared: PreparedConnection,
      options: {
        readonly omitIdleSubagents: boolean;
        readonly omitOlderSettled: boolean;
      },
    ) => {
      const endpoint = {
        query: {
          ...(options.omitIdleSubagents ? { omitIdleSubagents: "1" } : {}),
          ...(options.omitOlderSettled ? { omitOlderSettled: "1" } : {}),
        },
      };
      return executeAuthenticatedEnvironmentHttpRequest({
        prepared,
        signer,
        remoteAuthorization,
        group: "orchestration",
        method: "GET",
        url: (urls) => urls.sealedShell(endpoint),
        timeoutMs: DEFAULT_SEALED_SHELL_TIMEOUT_MS,
        request: ({ client, headers }) =>
          client.sealedShell({
            headers: withOrchestrationProtocolHeader(headers),
            ...endpoint,
          }),
      }).pipe(
        Effect.provideService(HttpClient.HttpClient, httpClient),
        Effect.map(Option.some<SealedShellEnvelope>),
        Effect.catchCause(() => Effect.succeed(Option.none<SealedShellEnvelope>())),
      );
    };

    const putEnvelopeOnCarrier = (
      carrierPrepared: PreparedConnection,
      slotId: SealedShellSlotId,
      envelope: SealedShellEnvelope,
    ) =>
      executeAuthenticatedEnvironmentHttpRequest({
        prepared: carrierPrepared,
        signer,
        remoteAuthorization,
        group: "orchestration",
        method: "POST",
        url: (urls) => urls.putSealedShellRelay({ params: { slotId } }),
        timeoutMs: DEFAULT_SEALED_SHELL_TIMEOUT_MS,
        request: ({ client, headers }) =>
          client.putSealedShellRelay({
            headers,
            params: { slotId },
            payload: envelope,
          }),
      }).pipe(
        Effect.provideService(HttpClient.HttpClient, httpClient),
        Effect.map(Option.some<SealedShellPutResult>),
        Effect.catchCause(() => Effect.succeed(Option.none<SealedShellPutResult>())),
      );

    const getEnvelopeFromCarrier = (
      carrierPrepared: PreparedConnection,
      slotId: SealedShellSlotId,
      query: { readonly afterSequence?: number; readonly databaseEpoch?: string },
    ) => {
      const endpoint = {
        params: { slotId },
        query: {
          ...(query.afterSequence === undefined
            ? {}
            : { afterSequence: String(query.afterSequence) }),
          ...(query.databaseEpoch === undefined ? {} : { databaseEpoch: query.databaseEpoch }),
        },
      };
      return executeAuthenticatedEnvironmentHttpRequest({
        prepared: carrierPrepared,
        signer,
        remoteAuthorization,
        group: "orchestration",
        method: "GET",
        url: (urls) => urls.getSealedShellRelay(endpoint),
        timeoutMs: DEFAULT_SEALED_SHELL_TIMEOUT_MS,
        request: ({ client, headers }) =>
          client.getSealedShellRelay({
            headers,
            ...endpoint,
          }),
      }).pipe(
        Effect.provideService(HttpClient.HttpClient, httpClient),
        Effect.map(Option.some<SealedShellRelayLookupResult>),
        Effect.catchCause(() => Effect.succeed(Option.none<SealedShellRelayLookupResult>())),
      );
    };

    const depositFromLiveSource: SealedShellSync["Service"]["depositFromLiveSource"] = Effect.fn(
      "SealedShellSync.depositFromLiveSource",
    )(function* (input) {
      if (input.prepared.descriptor?.capabilities.sealedShellSync !== true) {
        return { depositedCarriers: 0, keyRotated: false };
      }
      const carriers = (yield* listOnlineCarriers(input.sourceEnvironmentId)).slice(
        0,
        MAX_DEPOSIT_CARRIERS,
      );
      if (carriers.length === 0) {
        return { depositedCarriers: 0, keyRotated: false };
      }

      const expectedSlotId = computeSealedShellSlotId(input.keyBundle);
      const needingDeposit = carriers.filter((carrier) => {
        const key = `${input.sourceEnvironmentId}:${carrier.environmentId}:${expectedSlotId}`;
        const last = depositedSequences.get(key);
        return last === undefined || last < input.snapshotSequence;
      });
      if (needingDeposit.length === 0) {
        return { depositedCarriers: 0, keyRotated: false };
      }

      const envelope = yield* fetchSealedEnvelope(input.prepared, {
        omitIdleSubagents: input.omitIdleSubagents,
        omitOlderSettled: input.omitOlderSettled,
      });
      if (Option.isNone(envelope)) {
        return { depositedCarriers: 0, keyRotated: false };
      }

      const actualSlotId = envelope.value.header.slotId;
      const keyRotated = actualSlotId !== expectedSlotId;
      let depositedCarriers = 0;

      yield* Effect.forEach(
        needingDeposit,
        (carrier) =>
          putEnvelopeOnCarrier(carrier.prepared, actualSlotId, envelope.value).pipe(
            Effect.map((result) => {
              if (Option.isSome(result)) {
                const key = `${input.sourceEnvironmentId}:${carrier.environmentId}:${actualSlotId}`;
                const nextSeq = Math.max(
                  result.value.snapshotSequence,
                  envelope.value.header.snapshotSequence,
                );
                depositedSequences.set(key, nextSeq);
                depositedCarriers += 1;
              }
            }),
          ),
        { concurrency: MAX_DEPOSIT_CARRIERS },
      );

      return { depositedCarriers, keyRotated };
    });

    const pullForOfflineSource: SealedShellSync["Service"]["pullForOfflineSource"] = Effect.fn(
      "SealedShellSync.pullForOfflineSource",
    )(function* (input) {
      const carriers = yield* listOnlineCarriers(input.sourceEnvironmentId);
      if (carriers.length === 0) {
        return Option.none<PulledSealedShell>();
      }
      const slotId = computeSealedShellSlotId(input.keyBundle);
      const nowMs = yield* Clock.currentTimeMillis;

      const results = yield* Effect.forEach(
        carriers,
        (carrier) =>
          getEnvelopeFromCarrier(carrier.prepared, slotId, {
            ...(input.afterSequence === undefined ? {} : { afterSequence: input.afterSequence }),
            databaseEpoch: input.keyBundle.databaseEpoch,
          }).pipe(
            Effect.map((lookup): PulledSealedShell | null => {
              if (Option.isNone(lookup) || lookup.value.kind !== "envelope") return null;
              const { envelope } = lookup.value;
              if (envelope.header.databaseEpoch !== input.keyBundle.databaseEpoch) return null;
              if (
                input.afterSequence !== undefined &&
                envelope.header.snapshotSequence <= input.afterSequence
              ) {
                return null;
              }
              const opened = openSealedShellEnvelope(envelope, input.keyBundle, { nowMs });
              if (!opened.ok) return null;
              const decoded = decodeSealedShellPlaintext(textDecoder.decode(opened.plaintext));
              if (Option.isNone(decoded)) return null;
              if (
                decoded.value.environmentId !== input.sourceEnvironmentId ||
                decoded.value.snapshot.snapshotSequence !== envelope.header.snapshotSequence
              ) {
                return null;
              }
              return {
                snapshot: decoded.value.snapshot,
                header: envelope.header,
                carrierEnvironmentId: carrier.environmentId,
              };
            }),
          ),
        { concurrency: 4 },
      );

      let newest: PulledSealedShell | null = null;
      for (const candidate of results) {
        if (candidate === null) continue;
        if (
          newest === null ||
          candidate.snapshot.snapshotSequence > newest.snapshot.snapshotSequence
        ) {
          newest = candidate;
        }
      }
      return Option.fromNullishOr(newest);
    });

    return SealedShellSync.of({
      fetchKeyBundle,
      depositFromLiveSource,
      pullForOfflineSource,
      carrierAvailable: Stream.fromPubSub(carrierEvents),
    });
  }),
);
