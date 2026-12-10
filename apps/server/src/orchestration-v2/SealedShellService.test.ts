import * as NodeCrypto from "@effect/platform-node/NodeCrypto";
import * as NodeServices from "@effect/platform-node/NodeServices";
import {
  AuthAccessTokenType,
  AuthEnvironmentBootstrapTokenType,
  AuthTokenExchangeGrantType,
  EnvironmentHttpApi,
  EnvironmentId,
  ORCHESTRATION_PROTOCOL_HEADER,
  ORCHESTRATION_PROTOCOL_VERSION,
  ORCHESTRATION_PROTOCOL_VERSION_TEXT,
  ProjectId,
  ProviderInstanceId,
  SealedShellEnvelope,
  SealedShellKeyBundle,
  SealedShellPutResult,
  SealedShellRelayLookupResult,
  ThreadId,
  type ExecutionEnvironmentDescriptor,
  type OrchestrationV2ShellSnapshot,
} from "@t3tools/contracts";
import { computeSealedShellSlotId, openSealedShellEnvelope } from "@t3tools/shared/sealedShell";
import { describe, expect, it } from "@effect/vitest";
import * as Context from "effect/Context";
import * as SecureRandom from "effect/crypto/SecureRandom";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as FileSystem from "effect/FileSystem";
import * as Layer from "effect/Layer";
import * as Path from "effect/Path";
import * as Redacted from "effect/Redacted";
import * as Schema from "effect/Schema";
import * as Etag from "effect/http/Etag";
import * as HttpPlatform from "effect/http/HttpPlatform";
import * as HttpRouter from "effect/http/HttpRouter";
import * as HttpApi from "effect/http-api/HttpApi";
import * as HttpApiBuilder from "effect/http-api/HttpApiBuilder";

import * as EnvironmentAuth from "../auth/EnvironmentAuth.ts";
import * as AuthHttp from "../auth/http.ts";
import * as ServerSecretStore from "../auth/ServerSecretStore.ts";
import * as EnvironmentKeys from "../cloud/environmentKeys.ts";
import * as ServerConfig from "../config.ts";
import * as ServerEnvironment from "../environment/ServerEnvironment.ts";
import * as OrchestrationEventStore from "../persistence/OrchestrationEventStore.ts";
import * as SqlitePersistence from "../persistence/Sqlite.ts";
import * as ManagedPolicy from "../policy/ManagedPolicy.ts";
import { ProjectEnrichmentService } from "../project/ProjectEnrichmentService.ts";
import * as ServerSettings from "../serverSettings.ts";
import * as CommandReceiptStore from "./CommandReceiptStore.ts";
import * as OrchestrationHttp from "./http.ts";
import * as ProjectStore from "./ProjectStore.ts";
import * as ProviderAdapterRegistry from "./ProviderAdapterRegistry.ts";
import * as SealedShellService from "./SealedShellService.ts";
import * as ThreadManagementService from "./ThreadManagementService.ts";
import * as ProviderReplayHarness from "./testkit/ProviderReplayHarness.ts";

const makeTestServerLayer = (input: {
  readonly stateDir: string;
  readonly environmentId: EnvironmentId;
  readonly label: string;
}) => {
  const config = {
    stateDir: input.stateDir,
    secretsDir: `${input.stateDir}/secrets`,
    dbPath: `${input.stateDir}/statev2.sqlite`,
    environmentIdPath: `${input.stateDir}/environment-id`,
  } as unknown as ServerConfig.ServerConfig["Service"];

  const descriptor: ExecutionEnvironmentDescriptor = {
    environmentId: input.environmentId,
    label: input.label,
    platform: { os: "darwin", arch: "arm64" },
    serverVersion: "0.1.15",
    orchestrationProtocolVersion: ORCHESTRATION_PROTOCOL_VERSION,
    databaseMigration: 90,
    capabilities: { repositoryIdentity: true, sealedShellSync: true },
  };

  const base = Layer.mergeAll(
    Layer.succeed(ServerConfig.ServerConfig, config),
    Layer.succeed(ServerEnvironment.ServerEnvironment, {
      getEnvironmentId: Effect.succeed(input.environmentId),
      getDescriptor: Effect.succeed(descriptor),
    }),
    NodeServices.layer,
    NodeCrypto.layer,
  );

  const storage = Layer.mergeAll(ServerSecretStore.layer, SqlitePersistence.layerMemory).pipe(
    Layer.provideMerge(base),
  );

  const keys = EnvironmentKeys.layer.pipe(Layer.provideMerge(storage));
  return SealedShellService.layer.pipe(Layer.provideMerge(keys));
};

const makeShellSnapshot = (input: {
  readonly sequence: number;
  readonly settledAt: DateTime.Utc | null;
  readonly title: string;
}): OrchestrationV2ShellSnapshot => ({
  schemaVersion: 2,
  snapshotSequence: input.sequence,
  projects: [
    {
      id: ProjectId.make("project-1"),
      title: "Secret Project Name",
      workspaceRoot: "/Users/ebrar/secret-repo",
      repositoryIdentity: null,
      defaultModelSelection: null,
      scripts: [],
      createdAt: "2026-12-01T00:00:00.000Z",
      updatedAt: "2026-12-10T10:00:00.000Z",
    },
  ],
  threads: [
    {
      id: ThreadId.make("thread-1"),
      projectId: ProjectId.make("project-1"),
      title: input.title,
      providerInstanceId: ProviderInstanceId.make("codex"),
      modelSelection: { instanceId: ProviderInstanceId.make("codex"), model: "gpt-6.1-sol" },
      runtimeMode: "full-access",
      interactionMode: "default",
      branch: "main",
      worktreePath: null,
      activeProviderThreadId: null,
      lineage: {
        rootThreadId: ThreadId.make("thread-1"),
        parentThreadId: null,
        relationshipToParent: null,
      },
      forkedFrom: null,
      createdBy: "user",
      creationSource: "web",
      latestRunId: null,
      activeRunId: null,
      status: "idle",
      pendingRuntimeRequest: null,
      latestVisibleMessage: null,
      latestUserMessageAt: null,
      hasActionableProposedPlan: false,
      itemCount: 4,
      visibleItemCount: 4,
      createdAt: DateTime.makeUnsafe("2026-12-01T00:00:00.000Z"),
      updatedAt: DateTime.makeUnsafe("2026-12-10T10:00:00.000Z"),
      archivedAt: null,
      settledOverride: input.settledAt ? "settled" : null,
      settledAt: input.settledAt,
      lastVisitedAt: null,
      deletedAt: null,
    },
  ],
  archivedThreads: [],
});

const decodePlaintext = Schema.decodeUnknownSync(
  Schema.fromJsonString(SealedShellService.SealedShellPlaintextPayload),
);
const encodeJson = Schema.encodeSync(Schema.fromJsonString(Schema.Unknown));
const decodeKeyBundle = Schema.decodeUnknownSync(SealedShellKeyBundle);
const decodeEnvelope = Schema.decodeUnknownSync(SealedShellEnvelope);
const decodePutResult = Schema.decodeUnknownSync(SealedShellPutResult);
const decodeLookup = Schema.decodeUnknownSync(SealedShellRelayLookupResult);

describe("SealedShellService", () => {
  it.effect(
    "seals on source (Mac), stores opaque ciphertext on carrier (PC), opens on reader (Phone), and blocks revoked readers after rotation",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          const fs = yield* FileSystem.FileSystem;
          const path = yield* Path.Path;
          const tempRoot = yield* fs.makeTempDirectoryScoped({ prefix: "t3-sealed-shell-" });
          const macDir = path.join(tempRoot, "mac");
          const pcDir = path.join(tempRoot, "pc");

          const macLayer = makeTestServerLayer({
            stateDir: macDir,
            environmentId: EnvironmentId.make("env-mac"),
            label: "MacBook",
          });
          const pcLayer = makeTestServerLayer({
            stateDir: pcDir,
            environmentId: EnvironmentId.make("env-pc"),
            label: "Windows PC",
          });

          // 1. Phone receives Mac's key bundle while Mac is online.
          const { keyBundle, envelopeV10, envelopeV12 } = yield* Effect.gen(function* () {
            const mac = yield* SealedShellService.SealedShellService;
            const bundle = yield* mac.getKeyBundle;
            const env10 = yield* mac.sealSnapshot({
              snapshot: makeShellSnapshot({
                sequence: 10,
                settledAt: null,
                title: "Sensitive Mac Thread Title",
              }),
              omitIdleSubagents: true,
              omitOlderSettled: true,
            });
            const env12 = yield* mac.sealSnapshot({
              snapshot: makeShellSnapshot({
                sequence: 12,
                settledAt: DateTime.makeUnsafe("2026-12-10T10:05:00.000Z"),
                title: "Sensitive Mac Thread Title",
              }),
              omitIdleSubagents: true,
              omitOlderSettled: true,
            });
            return { keyBundle: bundle, envelopeV10: env10, envelopeV12: env12 };
          }).pipe(Effect.provide(macLayer));

          const slotId = computeSealedShellSlotId(keyBundle);
          expect(envelopeV12.header.slotId).toBe(slotId);

          // 2. PC stores Mac's sealed envelope on disk; disk file never contains plaintext titles.
          const putV12 = yield* Effect.gen(function* () {
            const pc = yield* SealedShellService.SealedShellService;
            return yield* pc.putRelayedEnvelope({ slotId, envelope: envelopeV12 });
          }).pipe(Effect.provide(pcLayer));
          expect(putV12).toEqual({ stored: true, snapshotSequence: 12 });

          const storedDiskFile = yield* fs.readFileString(
            path.join(pcDir, "sealed-shell-relay", `${slotId}.json`),
          );
          expect(storedDiskFile).not.toContain("Sensitive Mac Thread Title");
          expect(storedDiskFile).not.toContain("Secret Project Name");
          expect(storedDiskFile).not.toContain("env-mac");

          // 3. Anti-rollback: older sequence 10 does not overwrite sequence 12.
          const putV10 = yield* Effect.gen(function* () {
            const pc = yield* SealedShellService.SealedShellService;
            return yield* pc.putRelayedEnvelope({ slotId, envelope: envelopeV10 });
          }).pipe(Effect.provide(pcLayer));
          expect(putV10).toEqual({ stored: false, snapshotSequence: 12 });

          // 4. Restart PC (new layer reading same pcDir): Phone fetches from persisted disk cache.
          const pcLayerRestarted = makeTestServerLayer({
            stateDir: pcDir,
            environmentId: EnvironmentId.make("env-pc"),
            label: "Windows PC",
          });
          const lookup = yield* Effect.gen(function* () {
            const pc = yield* SealedShellService.SealedShellService;
            const notMod = yield* pc.getRelayedEnvelope({
              slotId,
              afterSequence: 12,
              databaseEpoch: keyBundle.databaseEpoch,
            });
            const found = yield* pc.getRelayedEnvelope({
              slotId,
              afterSequence: 10,
              databaseEpoch: keyBundle.databaseEpoch,
            });
            return { notMod, found };
          }).pipe(Effect.provide(pcLayerRestarted));

          expect(lookup.notMod).toEqual({ kind: "not_modified" });
          expect(lookup.found.kind).toBe("envelope");
          if (lookup.found.kind === "envelope") {
            const opened = openSealedShellEnvelope(lookup.found.envelope, keyBundle);
            expect(opened.ok).toBe(true);
            if (opened.ok) {
              const payload = decodePlaintext(new TextDecoder().decode(opened.plaintext));
              expect(payload.environmentId).toBe(EnvironmentId.make("env-mac"));
              expect(payload.snapshot.snapshotSequence).toBe(12);
              expect(payload.snapshot.threads[0]?.settledOverride).toBe("settled");
            }
          }

          // 5. Revocation rotates Mac's key: new slot & new ciphertext cannot be read by old keyBundle.
          const { rotatedBundle, envelopeV15 } = yield* Effect.gen(function* () {
            const mac = yield* SealedShellService.SealedShellService;
            const rotated = yield* mac.rotateKey;
            const env15 = yield* mac.sealSnapshot({
              snapshot: makeShellSnapshot({
                sequence: 15,
                settledAt: DateTime.makeUnsafe("2026-12-10T10:15:00.000Z"),
                title: "Post-revocation thread",
              }),
              omitIdleSubagents: true,
              omitOlderSettled: true,
            });
            return { rotatedBundle: rotated, envelopeV15: env15 };
          }).pipe(Effect.provide(macLayer));

          expect(rotatedBundle.keyId).not.toBe(keyBundle.keyId);
          expect(envelopeV15.header.slotId).not.toBe(slotId);
          expect(openSealedShellEnvelope(envelopeV15, keyBundle).ok).toBe(false);
          expect(openSealedShellEnvelope(envelopeV15, rotatedBundle).ok).toBe(true);

          // 6. Self-relay is rejected.
          const selfRelayExit = yield* Effect.gen(function* () {
            const mac = yield* SealedShellService.SealedShellService;
            return yield* Effect.exit(
              mac.putRelayedEnvelope({ slotId: envelopeV15.header.slotId, envelope: envelopeV15 }),
            );
          }).pipe(Effect.provide(macLayer));
          expect(selfRelayExit._tag).toBe("Failure");
        }).pipe(Effect.provide(NodeServices.layer)),
      ),
  );

  it.effect(
    "enforces auth scopes on sealed shell HTTP routes and rotates the sealed key when a client is revoked",
    () =>
      Effect.scoped(
        Effect.gen(function* () {
          class SealedHttpTestApi extends HttpApi.make("environment")
            .add(EnvironmentHttpApi.groups.auth)
            .add(EnvironmentHttpApi.groups.orchestration) {}

          const DEV_TOKEN = "sealed-shell-http-test-dev-token-that-is-long";

          const makeHttpHost = Effect.fn("SealedShellServiceTest.makeHttpHost")(function* (
            prefix: string,
          ) {
            const configLayer = Layer.effect(
              ServerConfig.ServerConfig,
              Effect.map(ServerConfig.ServerConfig, (cfg) => ({
                ...cfg,
                mode: "web" as const,
                devUrl: new URL("http://127.0.0.1:5173"),
                devAuthToken: Redacted.make(DEV_TOKEN),
              })),
            ).pipe(
              Layer.provide(ServerConfig.layerTest(process.cwd(), { prefix })),
              Layer.provide(NodeServices.layer),
            );

            const base = Layer.mergeAll(NodeServices.layer, NodeCrypto.layer).pipe(
              Layer.provideMerge(configLayer),
            );
            const storage = Layer.mergeAll(
              ServerSecretStore.layer,
              SqlitePersistence.layerMemory,
              ServerEnvironment.layerIdentity,
              ServerSettings.layerTest({}),
            ).pipe(Layer.provideMerge(base));
            const env = ServerEnvironment.layer.pipe(Layer.provideMerge(storage));
            const keys = EnvironmentKeys.layer.pipe(Layer.provideMerge(env));
            const sealed = SealedShellService.layer.pipe(Layer.provideMerge(keys));
            const auth = EnvironmentAuth.layer.pipe(
              Layer.provide(ManagedPolicy.layerTest()),
              Layer.provideMerge(sealed),
            );
            const runtime = ProviderReplayHarness.layerWithRegistry(
              { name: prefix },
              ProviderAdapterRegistry.layerFromAdapters([]),
              { runEffectWorker: false },
            ).pipe(Layer.provideMerge(auth));
            const commandReceipts = CommandReceiptStore.layer.pipe(Layer.provideMerge(runtime));
            const stores = Layer.mergeAll(
              ThreadManagementService.layer.pipe(Layer.provide(commandReceipts)),
              OrchestrationEventStore.layer,
              ProjectStore.layer,
              Layer.mock(ProjectEnrichmentService)({}),
            ).pipe(Layer.provideMerge(commandReceipts));

            const routes = HttpApiBuilder.layer(SealedHttpTestApi).pipe(
              Layer.provide(AuthHttp.layer),
              Layer.provide(OrchestrationHttp.layer),
              Layer.provide(AuthHttp.layerAuthenticatedAuth),
              Layer.provideMerge(stores),
              Layer.provideMerge(
                HttpPlatform.layer.pipe(
                  Layer.provideMerge(Layer.mergeAll(NodeServices.layer, NodeCrypto.layer)),
                  Layer.provideMerge(Etag.layerWeak),
                ),
              ),
            );

            const { handler, dispose } = HttpRouter.toWebHandler(routes, { disableLogger: true });
            yield* Effect.addFinalizer(() => Effect.promise(dispose));
            const built = yield* Layer.build(base);
            const random = Context.get(built, SecureRandom.SecureRandom);
            const ctx = Context.make(SecureRandom.SecureRandom, random);

            const exchangeToken = (scope?: string) =>
              Effect.promise(async () => {
                const params = new URLSearchParams({
                  grant_type: AuthTokenExchangeGrantType,
                  subject_token: DEV_TOKEN,
                  subject_token_type: AuthEnvironmentBootstrapTokenType,
                  requested_token_type: AuthAccessTokenType,
                });
                if (scope !== undefined) params.set("scope", scope);
                const res = await handler(
                  new Request("http://127.0.0.1/oauth/token", {
                    method: "POST",
                    body: params,
                  }),
                  ctx,
                );
                expect(res.status).toBe(200);
                const body = (await res.json()) as {
                  access_token: string;
                };
                const sessionRes = await handler(
                  new Request("http://127.0.0.1/api/auth/session", {
                    headers: { authorization: `Bearer ${body.access_token}` },
                  }),
                  ctx,
                );
                expect(sessionRes.status).toBe(200);
                const sessionBody = (await sessionRes.json()) as { sessionId?: string };
                return {
                  access_token: body.access_token,
                  sessionId: sessionBody.sessionId ?? "",
                };
              });

            return { handler, ctx, exchangeToken };
          });

          const mac = yield* makeHttpHost("t3-sealed-http-mac-");
          const pc = yield* makeHttpHost("t3-sealed-http-pc-");

          // Unauthenticated request gets 401.
          const unauthRes = yield* Effect.promise(() =>
            mac.handler(
              new Request("http://127.0.0.1/api/orchestration/sealed-shell/key"),
              mac.ctx,
            ),
          );
          expect(unauthRes.status).toBe(401);

          const macDesktop = yield* mac.exchangeToken();
          const macPhone = yield* mac.exchangeToken();
          const pcReadOnly = yield* pc.exchangeToken("orchestration:read");
          const pcOperate = yield* pc.exchangeToken();

          // Key endpoint returns key bundle with cache-control: no-store.
          const keyRes1 = yield* Effect.promise(() =>
            mac.handler(
              new Request("http://127.0.0.1/api/orchestration/sealed-shell/key", {
                headers: { authorization: `Bearer ${macDesktop.access_token}` },
              }),
              mac.ctx,
            ),
          );
          expect(keyRes1.status).toBe(200);
          expect(keyRes1.headers.get("cache-control")).toContain("no-store");
          const key1 = decodeKeyBundle(yield* Effect.promise(() => keyRes1.json()));

          // Sealed envelope endpoint seals current shell snapshot.
          const envRes = yield* Effect.promise(() =>
            mac.handler(
              new Request("http://127.0.0.1/api/orchestration/sealed-shell", {
                headers: {
                  authorization: `Bearer ${macDesktop.access_token}`,
                  [ORCHESTRATION_PROTOCOL_HEADER]: ORCHESTRATION_PROTOCOL_VERSION_TEXT,
                },
              }),
              mac.ctx,
            ),
          );
          expect(envRes.status).toBe(200);
          const envelope = decodeEnvelope(yield* Effect.promise(() => envRes.json()));
          const slotId = computeSealedShellSlotId(key1);
          expect(envelope.header.slotId).toBe(slotId);

          // Carrier relay PUT requires orchestration:operate (read-only gets 403).
          const forbiddenPut = yield* Effect.promise(() =>
            pc.handler(
              new Request(`http://127.0.0.1/api/orchestration/sealed-shell-relay/${slotId}`, {
                method: "POST",
                headers: {
                  authorization: `Bearer ${pcReadOnly.access_token}`,
                  "content-type": "application/json",
                },
                body: encodeJson(envelope),
              }),
              pc.ctx,
            ),
          );
          expect(forbiddenPut.status).toBe(403);

          // Operate-scoped token deposits envelope; read-only token can fetch it back.
          const okPut = yield* Effect.promise(() =>
            pc.handler(
              new Request(`http://127.0.0.1/api/orchestration/sealed-shell-relay/${slotId}`, {
                method: "POST",
                headers: {
                  authorization: `Bearer ${pcOperate.access_token}`,
                  "content-type": "application/json",
                },
                body: encodeJson(envelope),
              }),
              pc.ctx,
            ),
          );
          expect(okPut.status).toBe(200);
          expect(decodePutResult(yield* Effect.promise(() => okPut.json())).stored).toBe(true);

          const getRes = yield* Effect.promise(() =>
            pc.handler(
              new Request(`http://127.0.0.1/api/orchestration/sealed-shell-relay/${slotId}`, {
                headers: { authorization: `Bearer ${pcReadOnly.access_token}` },
              }),
              pc.ctx,
            ),
          );
          expect(getRes.status).toBe(200);
          const lookup = decodeLookup(yield* Effect.promise(() => getRes.json()));
          expect(lookup.kind).toBe("envelope");

          // Revoking Phone's session via /api/auth/clients/revoke rotates Mac's sealed key.
          const revokeRes = yield* Effect.promise(() =>
            mac.handler(
              new Request("http://127.0.0.1/api/auth/clients/revoke", {
                method: "POST",
                headers: {
                  authorization: `Bearer ${macDesktop.access_token}`,
                  "content-type": "application/json",
                },
                body: encodeJson({ sessionId: macPhone.sessionId }),
              }),
              mac.ctx,
            ),
          );
          expect(revokeRes.status).toBe(200);

          const keyRes2 = yield* Effect.promise(() =>
            mac.handler(
              new Request("http://127.0.0.1/api/orchestration/sealed-shell/key", {
                headers: { authorization: `Bearer ${macDesktop.access_token}` },
              }),
              mac.ctx,
            ),
          );
          expect(keyRes2.status).toBe(200);
          const key2 = decodeKeyBundle(yield* Effect.promise(() => keyRes2.json()));
          expect(key2.keyId).not.toBe(key1.keyId);
          expect(computeSealedShellSlotId(key2)).not.toBe(slotId);
        }),
      ),
  );
});
