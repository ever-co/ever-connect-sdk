/**
 * The App's command line. Each line it prints is one JSON object with no secret in it.
 *
 *   node src/main.ts connect     redeem EVER_CONNECT_CODE (once), then send one heartbeat
 *   node src/main.ts heartbeat   send one heartbeat
 *   node src/main.ts status      what the platform knows of this App's connection
 *   node src/main.ts run         connect if needed, then a heartbeat now and every
 *                                EVER_HEARTBEAT_INTERVAL_S seconds until stopped (Ctrl-C)
 */
import { resolve } from 'node:path';
import { type AppConfig, connect, connectedClient, heartbeat, heartbeatEvery, self } from './app.ts';

const env = process.env;

function config(): AppConfig {
  const appId = env.EVER_APP_ID;
  if (!appId) throw new Error('EVER_APP_ID is needed: the App id the Connect dialog shows');
  return {
    apiUrl: env.EVER_PLATFORM_API_URL || 'https://api.ever.co',
    appId,
    version: env.EVER_APP_VERSION || '1.0.0',
    statePath: resolve(env.EVER_APP_STATE || '.ever-connect/state.json'),
    tenantId: env.EVER_APP_TENANT_ID || undefined,
    tenantName: env.EVER_APP_TENANT_NAME || undefined,
    // Only for a local mock platform, whose documents name another issuer than its address.
    client: env.EVER_PLATFORM_ISSUER ? { issuer: env.EVER_PLATFORM_ISSUER } : undefined,
  };
}

const print = (event: string, fields: object) => console.log(JSON.stringify({ at: new Date().toISOString(), event, ...fields }));

async function main(command: string | undefined): Promise<void> {
  const c = config();
  switch (command) {
    case 'connect': {
      print('connected', await connect(c, env.EVER_CONNECT_CODE));
      print('heartbeat', await heartbeat(c));
      return;
    }
    case 'heartbeat':
      print('heartbeat', await heartbeat(c));
      return;
    case 'status':
      print('status', await self(c));
      return;
    case 'run': {
      const every = heartbeatEvery(env.EVER_HEARTBEAT_INTERVAL_S);
      print('connected', await connect(c, env.EVER_CONNECT_CODE));
      const client = connectedClient(c);
      const beat = async () => print('heartbeat', await heartbeat(c, client).catch((e: Error) => ({ error: e.name, message: e.message })));
      await beat();
      const timer = setInterval(beat, every * 1000);
      process.once('SIGINT', () => clearInterval(timer));
      process.once('SIGTERM', () => clearInterval(timer));
      return;
    }
    default:
      throw new Error('usage: node src/main.ts connect | heartbeat | status | run');
  }
}

main(process.argv[2]).catch((error: Error) => {
  print('failed', { error: error.name, message: error.message });
  process.exitCode = 1;
});
