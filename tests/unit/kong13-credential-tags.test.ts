import 'reflect-metadata';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { withoutUnsupportedTags } from '../../apps/console-api/src/modules/workspaces/workspace-resolver.service';
import { diffTransferGraphs, normalizeCaptureGraph, serializeDeck11 } from '../../apps/console-api/src/modules/config-transfer';
import { SecretService } from '../../apps/console-api/src/infrastructure/secret.service';
import { AuthorizationService } from '../../apps/console-api/src/modules/authorization/authorization.service';
import { MutationService } from '../../apps/console-api/src/modules/mutations/mutation.service';
import { ConfigurationNativeService } from '../../apps/console-api/src/modules/configuration/configuration-native.service';
import type { ConfigurationPlanStep } from '../../apps/console-api/src/modules/configuration/configuration.types';
import { graph, id } from './m8-config-transfer.fixture';
import { executionFixture } from './execution-test-fixture';
import { payWorkspaceId, workspaceFixture } from './workspace-test-fixture';

const kong13KeyAuth = { fields: [{ id: { type: 'string' } }, { created_at: { type: 'integer' } }, { consumer: { type: 'foreign' } }, { key: { type: 'string' } }] };
const kong15KeyAuth = { fields: [...kong13KeyAuth.fields, { tags: { type: 'set' } }] };

function kong13KeyAuthSchema() {
  return {
    fields: [
      { id: { type: 'string', uuid: true, auto: true } },
      { created_at: { type: 'integer', auto: true } },
      { consumer: { type: 'foreign', reference: 'consumers', required: true } },
      { key: { type: 'string', required: true, unique: true } },
    ],
  };
}

describe('Kong 1.3 credential tags', () => {
  it('drops the inherited workspace tag when the native credential schema has no tags field', () => {
    expect(withoutUnsupportedTags({ key: 'k', tags: ['kos-ws-pay'] }, kong13KeyAuth)).toEqual({ key: 'k' });
  });
  it('keeps tags when the schema supports them or the schema is unknown/empty', () => {
    expect(withoutUnsupportedTags({ key: 'k', tags: ['kos-ws-pay'] }, kong15KeyAuth)).toEqual({ key: 'k', tags: ['kos-ws-pay'] });
    expect(withoutUnsupportedTags({ key: 'k', tags: ['a'] }, null)).toEqual({ key: 'k', tags: ['a'] });
    expect(withoutUnsupportedTags({ key: 'k', tags: ['a'] }, { fields: [] })).toEqual({ key: 'k', tags: ['a'] });
  });
});

describe('Kong 1.3 configuration-native credential rollback/write path', () => {
  beforeEach(() => {
    vi.stubEnv('CONSOLE_ENCRYPTION_KEY', 'a8'.repeat(32));
    vi.stubEnv('APP_SECRET', 'kong13-native-credential-test-secret-32chars');
  });
  afterEach(() => vi.unstubAllEnvs());

  it('diffTransferGraphs strips tags for Kong 1.3 key-auth credential create and update in rollback mode', () => {
    const makeKong13Graph = () => {
      const g = graph();
      g.kongVersion = '1.3.0';
      g.schemas.kongVersion = '1.3.0';
      g.schemas.adapterVersion = 'kong-oss-1.5-v1';
      g.adapterVersion = 'kong-oss-1.5-v1';
      g.schemas.entities.keyauth_credentials = kong13KeyAuthSchema();
      g.objects = g.objects.filter(o => o.entityType === 'consumers' || o.credentialKind === 'key-auth');
      const cred = g.objects.find(o => o.credentialKind === 'key-auth')!;
      delete cred.payload.tags;
      return g;
    };

    const historic = makeKong13Graph();
    const baselineCreate = makeKong13Graph();
    baselineCreate.objects = baselineCreate.objects.filter(o => o.entityType === 'consumers');
    const createDiff = diffTransferGraphs(
      baselineCreate,
      normalizeCaptureGraph(historic, { [historic.scope.workspaceId]: 'test' }),
      { mode: 'rollback', rollbackBaselineVerified: true },
    );
    const createChange = createDiff.changes.find(c => c.credentialKind === 'key-auth');
    expect(createChange?.action).toBe('create');
    expect(createChange?.blockerCodes).toEqual([]);
    expect(createChange?.effectivePayload).not.toHaveProperty('tags');
    expect(createChange?.writePayload).not.toHaveProperty('tags');

    const baselineUpdate = makeKong13Graph();
    baselineUpdate.objects.find(o => o.credentialKind === 'key-auth')!.payload.key = 'rotated-key-before';
    const updateDiff = diffTransferGraphs(
      baselineUpdate,
      normalizeCaptureGraph(historic, { [historic.scope.workspaceId]: 'test' }),
      { mode: 'rollback', rollbackBaselineVerified: true },
    );
    const updateChange = updateDiff.changes.find(c => c.credentialKind === 'key-auth');
    expect(updateChange?.action).toBe('update');
    expect(updateChange?.blockerCodes).toEqual([]);
    expect(updateChange?.effectivePayload).not.toHaveProperty('tags');
    expect(updateChange?.writePayload).not.toHaveProperty('tags');

    // Kong 1.3.0 must NOT relax Kong 1.5's lazy len_min=1 equivalence.
    const baselineLenMin = makeKong13Graph();
    (baselineLenMin.schemas.entities.consumers as any).fields.find((f: any) => f.username).username.len_min = 1;
    expect(() => diffTransferGraphs(
      baselineLenMin,
      normalizeCaptureGraph(historic, { [historic.scope.workspaceId]: 'test' }),
      { mode: 'rollback', rollbackBaselineVerified: true },
    )).toThrow('CONFIGURATION_DIFF_SCOPE_MISMATCH');

    // Unsupported Kong lines remain fail closed.
    const unsupported = makeKong13Graph();
    unsupported.kongVersion = '2.0.0';
    unsupported.schemas.kongVersion = '2.0.0';
    const unsupportedTarget = makeKong13Graph();
    unsupportedTarget.kongVersion = '2.0.0';
    unsupportedTarget.schemas.kongVersion = '2.0.0';
    expect(() => diffTransferGraphs(
      unsupported,
      normalizeCaptureGraph(unsupportedTarget, { [unsupportedTarget.scope.workspaceId]: 'test' }),
      { mode: 'rollback', rollbackBaselineVerified: true },
    )).toThrow('CONFIGURATION_SCHEMA_BINDING_MISMATCH');

    // decK export still refuses Kong 1.3 credentials because credentialTransfer=false.
    expect(() => serializeDeck11(historic)).toThrow('CONFIGURATION_CREDENTIALS_UNSUPPORTED_KONG_VERSION');
  });

  it('ConfigurationNativeService.execute strips inherited tags for Kong 1.3 key-auth CREATE and posts without tags', async () => {
    const cid = '20000000-0000-4000-8000-000000000001';
    const consumerId = '20000000-0000-4000-8000-000000000010';
    const credId = '20000000-0000-4000-8000-000000000020';
    const actor = { id: '20000000-0000-4000-8000-000000000003', username: 'kong13-executor', superAdmin: false };
    const secrets = new SecretService();
    const ws = workspaceFixture(cid);
    const execution = { ...executionFixture(), authorizationPointTimeoutMs: () => 5000 };
    const records = new Map<string, any>();
    const grants: any[] = ['consumers', 'key-auth'].flatMap(module =>
      ['read', 'write', 'delete'].map(action => ({ module, action, scope_type: 'global', scope_values: [], cluster_id: cid, workspace_id: payWorkspaceId })),
    );
    const parentConsumer = { id: consumerId, username: 'e2e-app', tags: ['kos-ws-pay'] };
    let createdCred: any = null;
    const db: any = {
      one: vi.fn(async (sql: string, p: any[]) => {
        if (sql.includes('FROM users')) return { id: actor.id, username: actor.username, status: 'active', super_admin: false, permissions_epoch: 1, credential_epoch: 1 };
        if (sql.includes('iam_epoch')) return { version: 1 };
        if (sql.includes('FROM clusters')) return { id: cid, execution_mode: 'direct', version: '1.3.0' };
        if (sql.includes('FROM mutation_operations')) return [...records.values()].find(r => r.id === (p[1] ?? p[0]) || r.idempotency_key === p[1]) ?? null;
        throw new Error(`Unexpected fixture query: ${sql}`);
      }),
      query: vi.fn(async (sql: string) => {
        if (sql.includes('iam_effective_grants')) return grants;
        if (sql.includes('mutation_operations')) return [...records.values()].filter(r => ['running', 'uncertain'].includes(r.state));
        throw new Error(`Unexpected fixture collection: ${sql}`);
      }),
      exec: vi.fn(async (sql: string, p: any[]) => {
        if (sql.startsWith('INSERT INTO mutation_operations')) {
          records.set(p[4], { id: p[0], cluster_id: p[1], actor_id: p[2], action: p[3], idempotency_key: p[4], request_hash: p[5], workflow_id: p[6], request_id: p[7], entity_type: p[8], entity_id: p[9], before_secret: p[10], payload_secret: p[11], workspace_id: p[12], transport_scope: p[13], impact: JSON.parse(p[14]), state: 'running' });
          return 1;
        }
        const row = [...records.values()].find(r => r.id === p[0]);
        if (!row) throw new Error('Missing fixture operation');
        if (sql.includes('remote_started=true')) row.remote_started = true;
        else if (sql.includes('remote_completed=true')) Object.assign(row, { remote_completed: true, entity_id: p[1], result_secret: p[2] });
        else if (sql.includes("state='succeeded'")) Object.assign(row, { state: 'succeeded', safe_result: JSON.parse(p[1]) });
        else throw new Error(`Unexpected fixture update: ${sql}`);
        return 1;
      }),
    };
    db.transaction = async (fn: any) => fn(db);

    const kong: any = {
      transportScope: vi.fn(async () => cid),
      schema: vi.fn(async (_cid: string, entity: string) => entity === 'keyauth_credentials' ? kong13KeyAuthSchema() : { fields: [] }),
      request: vi.fn(async (_cid: string, method: string, path: string, body: any) => {
        if (method === 'GET' && path === `/consumers/${consumerId}`) return structuredClone(parentConsumer);
        if (method === 'POST' && path === `/consumers/${consumerId}/key-auth`) {
          if (Object.hasOwn(body ?? {}, 'tags')) throw new Error('Kong 1.3 rejects tags on key-auth');
          createdCred = { id: credId, consumer: { id: consumerId }, key: body.key };
          return structuredClone(createdCred);
        }
        if (method === 'GET' && path === `/consumers/${consumerId}/key-auth/${credId}`) return structuredClone(createdCred);
        throw new Error(`Unexpected Kong call: ${method} ${path}`);
      }),
    };
    const authz = new AuthorizationService(db, ws.resolver, kong, execution);
    const mutations = new MutationService(db, { withLock: vi.fn(async (_k: any, fn: any) => fn()) } as any, secrets, { append: vi.fn(async () => undefined) } as any, kong, authz, ws.resolver, execution);
    const access: any = { description: vi.fn(async () => ({ actor, scope: { clusterId: cid, workspaceId: payWorkspaceId }, jobId: 'job-13', requestId: 'req-13', ip: '127.0.0.1' })), assertCurrent: vi.fn(), currentJob: () => ({ jobId: 'job-13' }) };
    const credStore: any = { save: vi.fn(async () => undefined) };
    const native = new ConfigurationNativeService(access, kong, execution, secrets, authz, ws.resolver, mutations, { archiveAndDelete: vi.fn() } as any, credStore, { upsert: vi.fn() } as any);

    const body = { id: credId, consumer: { id: consumerId }, key: 'e2e-kong13-key' };
    const bodyHmac = secrets.fingerprint(body);
    const beforeHmac = secrets.fingerprint(null);
    const step: ConfigurationPlanStep = {
      stepId: 'kong13-cred-create',
      stepOrder: 1,
      objectKey: `credentials:key-auth:${consumerId}:${credId}`,
      entityType: 'credentials',
      credentialKind: 'key-auth',
      parentId: consumerId,
      objectWorkspaceId: payWorkspaceId,
      clearMap: [],
      nativeId: null,
      allocatedNativeId: credId,
      permissionAction: 'write',
      mutationAction: 'create',
      dependencies: [],
      body,
      before: null,
      bodyHmac,
      beforeHmac,
      nativeRequests: [{ method: 'POST', canonicalPath: `/consumers/${consumerId}/key-auth`, body, bodyHmac, beforeHmac }],
      referenceOnly: false,
      blockerCodes: [],
      maskedDiff: [],
    };

    const result = await native.execute({} as any, step, 'job-step-1');
    expect(result.receipt).toMatchObject({ state: 'succeeded', remoteStarted: true, remoteCompleted: true, entityId: credId });
    const postCall = kong.request.mock.calls.find((c: any[]) => c[1] === 'POST');
    expect(postCall).toBeTruthy();
    expect(postCall[3]).toEqual(body);
    expect(postCall[3]).not.toHaveProperty('tags');
    expect(kong.schema).toHaveBeenCalledWith(cid, 'keyauth_credentials');
    expect(credStore.save).toHaveBeenCalledWith(cid, consumerId, 'key-auth', createdCred, body);
  });

  it('aligns persisted Kong version checks with 1.3.x-1.5.x via SQL054 without mutating historical migrations', () => {
    const up = readFileSync(resolve('apps/console-api/src/infrastructure/migrations/054_m8_kong_13_15_version_checks.sql'), 'utf8');
    const down = readFileSync(resolve('deploy/db-rollback/054_m8_kong_13_15_version_checks.down.sql'), 'utf8');
    const m011 = readFileSync(resolve('apps/console-api/src/infrastructure/migrations/011_m8_configuration.sql'), 'utf8');
    const m027 = readFileSync(resolve('apps/console-api/src/infrastructure/migrations/027_m11_target_result_observations.sql'), 'utf8');

    for (const name of ['config_snapshot_versions_kong_version_check', 'configuration_plan_versions_kong_version_check', 'm11_validate_target_result_observation']) {
      expect(up).toContain(name);
      expect(down).toContain(name);
    }
    expect(up).toContain("'^1\\.[345]\\.\\d+$'");
    expect(up).toContain("'^1\\.[345]\\.[0-9]+$'");
    expect(down).toContain("'^1\\.5\\.\\d+$'");
    expect(down).toContain("'^1\\.5\\.[0-9]+$'");
    expect(down).toContain("DELETE FROM schema_migrations WHERE name = '054_m8_kong_13_15_version_checks.sql'");
    expect(m011).toContain("CHECK(kong_version ~ '^1\\.5\\.\\d+$')");
    expect(m027).toContain("v_cluster.version!~'^1\\.5\\.[0-9]+$'");
  });
});
