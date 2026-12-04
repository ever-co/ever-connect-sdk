// The App against the mock platform: it connects with the code minted for its own product
// (`app:<app id>`, `kind: app`), sends heartbeats and reads its own connection. Every answer is
// checked against the platform's published contract (the mock's own answers too), every call is a
// documented row, and nothing the App keeps or prints holds the code.
import { mkdtempSync, readFileSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { SDK_VERSION } from '@ever-co/connect-sdk';
// @ts-expect-error: a plain ES module of this repository (no type declarations).
import { createMockPlatform } from 'ever-mock-platform';
import { afterEach, describe, expect, it } from 'vitest';
import { type AppConfig, connect, connectedClient, heartbeat, heartbeatEvery, productOf, readState, self } from '../src/app.ts';
import { type CheckedAnswer, checkingFetch } from './contract.ts';

const ISSUER = 'https://mock-platform.test';
const APP_ID = '01JMQCK0APP0000000000000A1';
const OTHER_APP_ID = '01JMQCK0APP0000000000000B2';
const CODE = 'EVC-APPS-0000-0001';

interface Mock {
  readonly url: string;
  readonly state: { now(): number; instance(id: string): Record<string, unknown> | undefined };
  close(): Promise<void>;
}

let mock: Mock | null = null;
afterEach(async () => {
  await mock?.close();
  mock = null;
});

async function start(): Promise<{
  mock: Mock;
  config: AppConfig;
  answers: CheckedAnswer[];
  admin: (path: string, body: unknown) => Promise<unknown>;
}> {
  const m = createMockPlatform({ config: { issuer: ISSUER } }) as Mock & { listen(port: number, host: string): Promise<{ url: string }> };
  const { url } = await m.listen(0, '127.0.0.1');
  mock = { url, state: m.state, close: () => m.close() };
  const admin = async (path: string, body: unknown) => {
    const res = await globalThis.fetch(`${url}/__mock/${path}`, {
      method: path === 'requests' ? 'GET' : 'POST',
      headers: { 'content-type': 'application/json' },
      body: path === 'requests' ? undefined : JSON.stringify(body),
    });
    expect(res.status, path).toBeLessThan(300);
    return res.json();
  };
  const answers: CheckedAnswer[] = [];
  const config: AppConfig = {
    apiUrl: url,
    appId: APP_ID,
    version: '1.4.0',
    statePath: join(mkdtempSync(join(tmpdir(), 'app-connect-')), 'state.json'),
    tenantId: 'workspace-1',
    tenantName: 'Front desk',
    client: { issuer: ISSUER, now: () => m.state.now(), fetch: checkingFetch(answers) },
  };
  return { mock, config, answers, admin };
}

describe('the App connects, beats and reads its connection', () => {
  it('redeems its own code as kind app, links its workspace, and keeps only its key and ids', async () => {
    const { mock, config, admin } = await start();
    await admin('codes', { code: CODE, product: productOf(config) });

    const done = await connect(config, CODE);
    expect(done.reused).toBe(false);
    expect(done.status).toBe('active');
    const instance = mock.state.instance(done.instanceId);
    expect(instance?.kind).toBe('app');
    expect(instance?.product).toBe(`app:${APP_ID}`);
    expect(instance?.serves_products).toEqual([]);

    const state = readState(config.statePath);
    expect(state?.instance_id).toBe(done.instanceId);
    expect(state?.link_id).toBe(done.linkId);
    const kept = readFileSync(config.statePath, 'utf8');
    expect(kept).not.toContain(CODE);
    expect(kept).not.toContain('evit_');
    if (process.platform !== 'win32') expect(statSync(config.statePath).mode & 0o077).toBe(0);

    // A restart: the state file holds the connection, so no code and no request.
    const again = await connect(config, undefined);
    expect(again).toEqual({ ...done, reused: true });
  });

  it('sends heartbeats (one a minute is accepted) and reads what the platform knows of it', async () => {
    const { config, answers, admin } = await start();
    await admin('codes', { code: CODE, product: productOf(config) });
    const { instanceId, linkId } = await connect(config, CODE);
    // One client for the App's life: its instance token is reused.
    const client = connectedClient(config);

    const first = await heartbeat(config, client);
    expect(first).toMatchObject({ recorded: true });
    expect(await heartbeat(config, client)).toMatchObject({ recorded: false, retryAfterS: expect.any(Number) });
    await admin('clock', { advance: 120 });
    expect(await heartbeat(config, client)).toMatchObject({ recorded: true });

    const me = await self(config, client);
    expect(me).toMatchObject({ instanceId, product: `app:${APP_ID}`, kind: 'app', status: 'active' });
    expect(me.lastSeenAt).not.toBeNull();
    expect(me.links).toEqual([expect.objectContaining({ id: linkId, state: 'active' })]);

    // Every call is a documented row, named by the App's own product in the User-Agent; the record
    // never holds a body, a code or a token.
    const calls = (await admin('requests', undefined)) as { method: string; path_template: string; status: number; user_agent: string }[];
    expect(calls.filter((c) => !c.path_template.startsWith('/__mock')).map((c) => `${c.method} ${c.path_template} ${c.status}`)).toEqual([
      'POST /v1/connect/redeem 201',
      'POST /v1/instances/token 200',
      'POST /v1/instances/me/heartbeat 200',
      'POST /v1/instances/me/heartbeat 429',
      'POST /v1/instances/me/heartbeat 200',
      'GET /v1/instances/me 200',
    ]);
    for (const c of calls.filter((c) => c.path_template.startsWith('/v1/')))
      expect(c.user_agent).toBe(`ever-connect-sdk/${SDK_VERSION} (app:${APP_ID}/1.4.0)`);
    expect(JSON.stringify(calls)).not.toContain(CODE);
    // Every answer the App received fits the platform's published contract.
    expect(answers.map((a) => `${a.operationId} ${a.status}`)).toEqual([
      'connectRedeem 201',
      'instanceToken 200',
      'instanceHeartbeat 200',
      'instanceHeartbeat 429',
      'instanceHeartbeat 200',
      'getInstanceSelf 200',
    ]);
    for (const a of answers) expect(a.errors, `${a.operationId} ${a.status}`).toEqual([]);
  });

  it('a code for another App, or another App id, connects nothing; the state file keeps the key for a retry', async () => {
    const { config, answers, admin } = await start();
    await admin('codes', { code: CODE, product: `app:${OTHER_APP_ID}` });
    await expect(connect(config, CODE)).rejects.toMatchObject({ status: 422, code: 'product_mismatch' });
    const state = readState(config.statePath);
    expect(state?.instance_id).toBeNull();
    expect(state?.kid).toMatch(/\S/);
    await expect(connect({ ...config, appId: OTHER_APP_ID }, CODE)).rejects.toThrow(/belongs to another App/);
    expect(() => productOf({ appId: APP_ID.toLowerCase() })).toThrow(TypeError);
    await expect(heartbeat(config)).rejects.toThrow(/not connected yet/);
    // The refusal is the contract's problem document; nothing else was sent.
    expect(answers).toEqual([{ operationId: 'connectRedeem', status: 422, errors: [] }]);
  });

  it('heartbeats are never closer than the platform allows', () => {
    expect(heartbeatEvery(undefined)).toBeGreaterThanOrEqual(60);
    expect(heartbeatEvery('60')).toBe(60);
    expect(() => heartbeatEvery('59')).toThrow(TypeError);
    expect(() => heartbeatEvery('1.5')).toThrow(TypeError);
  });
});
