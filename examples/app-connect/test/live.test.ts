// The same App against a real Ever Platform API. Skipped unless EVER_LIVE_API_URL and
// EVER_LIVE_APP_ID are set; it makes real requests and, on its first run, spends a real connect
// code, so it never runs in CI. Run it from this folder:
//
//   EVER_LIVE_API_URL=https://api.ever.co EVER_LIVE_APP_ID=<app id> \
//   EVER_LIVE_STATE=<a private path> EVER_LIVE_CONNECT_CODE=<the code, first run only> pnpm test
//
// The state file is the App's credential: keep it outside any repository. What the test prints
// holds no code, key or token.
import { describe, expect, it } from 'vitest';
import { connect, connectedClient, heartbeat, self } from '../src/app.ts';
import { type CheckedAnswer, checkingFetch } from './contract.ts';

const env = process.env;
const live = Boolean(env.EVER_LIVE_API_URL && env.EVER_LIVE_APP_ID);

describe.skipIf(!live)('against a real Ever Platform API (EVER_LIVE_API_URL)', () => {
  it('connects once, sends a heartbeat and reads an active connection; every answer fits the contract', async () => {
    if (!env.EVER_LIVE_STATE) throw new Error('EVER_LIVE_STATE: where the App keeps its credential (outside any repository)');
    const answers: CheckedAnswer[] = [];
    const config = {
      apiUrl: env.EVER_LIVE_API_URL as string,
      appId: env.EVER_LIVE_APP_ID as string,
      version: env.EVER_LIVE_APP_VERSION || '1.0.0',
      statePath: env.EVER_LIVE_STATE,
      tenantId: env.EVER_LIVE_TENANT_ID || 'main',
      tenantName: env.EVER_LIVE_TENANT_NAME || undefined,
      client: { fetch: checkingFetch(answers) },
    };
    const connected = await connect(config, env.EVER_LIVE_CONNECT_CODE || undefined);
    const client = connectedClient(config);
    const beat = await heartbeat(config, client);
    const me = await self(config, client);
    console.log(JSON.stringify({ connected, heartbeat: beat, self: me, answers }, null, 2));

    expect(me).toMatchObject({ instanceId: connected.instanceId, product: `app:${config.appId}`, kind: 'app', status: 'active' });
    expect(me.links.some((l) => l.state === 'active')).toBe(true);
    for (const a of answers) expect(a.errors, `${a.operationId} ${a.status}`).toEqual([]);
  }, 60_000);
});
