/**
 * A minimal App that connects to Ever Platform with the Ever Connect SDK.
 *
 * The App's organization adds it on app.ever.co (Apps, Add app) and presses Connect: that mints a
 * single-use connect code for the App's own product, `app:<app id>`. The App then:
 *
 * 1. redeems the code once with a connect key of its own (`kind: app`), which links it to the
 *    organization: the Apps page shows it as connected;
 * 2. keeps its connect key and its Registry id in a state file (its credential: keep it private);
 * 3. reports that it is alive with a heartbeat (at most one a minute is accepted).
 *
 * Every request goes through the SDK client, which checks each body against the platform's contract
 * before anything is sent. Nothing here prints the code, the key or a token.
 */
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import {
  type AppProduct,
  CONSTANTS,
  createEverPlatformClient,
  type EverPlatformClient,
  type EverPlatformClientOptions,
  generateInstanceKeyPair,
  isAppProduct,
  makeNodeSigner,
  ProblemError,
} from '@ever-co/connect-sdk';

/** What the App needs to know. */
export interface AppConfig {
  /** The platform's API (`EVER_PLATFORM_API_URL`, default `https://api.ever.co`). */
  readonly apiUrl: string;
  /** The App's id on Ever Platform (`EVER_APP_ID`, shown with the code by the Connect dialog). */
  readonly appId: string;
  /** The App's own version, `major.minor.patch` (`EVER_APP_VERSION`). */
  readonly version: string;
  /** Where the App keeps its connect key and Registry id (`EVER_APP_STATE`). */
  readonly statePath: string;
  /** The App's own id for the workspace it links (`EVER_APP_TENANT_ID`, default `main`). */
  readonly tenantId?: string;
  /** A name people recognise for that workspace (`EVER_APP_TENANT_NAME`). */
  readonly tenantName?: string;
  /** More client options (tests: a mock's issuer, its clock). */
  readonly client?: Partial<Omit<EverPlatformClientOptions, 'baseUrl' | 'userAgentProduct' | 'signer' | 'registryInstanceId'>>;
}

/** The state file: the App's credential. */
export interface AppState {
  readonly product: AppProduct;
  /** The connect key, PKCS#8 DER in base64. */
  readonly connect_key: string;
  /** The key id the platform assigned to the connect key. */
  readonly kid: string;
  /** Set once the redeem answered. */
  readonly instance_id: string | null;
  readonly status: string | null;
  readonly link_id: string | null;
}

/** What `connect` did. */
export interface Connected {
  readonly instanceId: string;
  readonly status: string;
  readonly linkId: string | null;
  /** True when the state file already held a connection (no request was made). */
  readonly reused: boolean;
}

/** What a heartbeat answered. */
export type Heartbeat =
  | { readonly recorded: boolean; readonly serverTime: string }
  | { readonly recorded: false; readonly retryAfterS: number };

/** The App's product, `app:<app id>`. */
export function productOf(config: Pick<AppConfig, 'appId'>): AppProduct {
  const product = `app:${config.appId}`;
  if (!isAppProduct(product)) throw new TypeError('EVER_APP_ID is the App id the Connect dialog shows (26 characters)');
  return product;
}

export function readState(path: string): AppState | null {
  if (!existsSync(path)) return null;
  const state = JSON.parse(readFileSync(path, 'utf8')) as AppState;
  if (!isAppProduct(state.product) || typeof state.connect_key !== 'string') throw new Error(`${path} is not a state file of this App`);
  return state;
}

/** Writes the state file whole (a new file, then a rename), readable by its owner only. */
export function writeState(path: string, state: AppState): void {
  mkdirSync(dirname(path), { recursive: true });
  const next = `${path}.next`;
  writeFileSync(next, `${JSON.stringify(state, null, 2)}\n`, { mode: 0o600 });
  renameSync(next, path);
}

function clientOf(config: AppConfig, state: AppState | null) {
  return createEverPlatformClient({
    ...config.client,
    baseUrl: config.apiUrl,
    userAgentProduct: { product: productOf(config), version: config.version },
    signer: state ? makeNodeSigner(Buffer.from(state.connect_key, 'base64')) : undefined,
    registryInstanceId: () => state?.instance_id ?? null,
  });
}

/**
 * Connects the App: redeems `code` once. With a state file that already holds a connection it
 * makes no request and needs no code. The connect key is written before the redeem, and the redeem
 * is keyed by that key, so a retry after a lost answer gets the same answer, not a second
 * connection.
 */
export async function connect(config: AppConfig, code: string | undefined): Promise<Connected> {
  const product = productOf(config);
  let state = readState(config.statePath);
  if (state && state.product !== product) throw new Error(`${config.statePath} belongs to another App (${state.product})`);
  if (state?.instance_id) return { instanceId: state.instance_id, status: state.status ?? 'active', linkId: state.link_id, reused: true };
  if (!code) throw new Error('EVER_CONNECT_CODE is needed once: the code the Connect dialog shows');
  if (!state) {
    const pair = generateInstanceKeyPair();
    state = {
      product,
      connect_key: Buffer.from(pair.privateKeyPkcs8Der).toString('base64'),
      kid: pair.kid,
      instance_id: null,
      status: null,
      link_id: null,
    };
    writeState(config.statePath, state);
  }
  const signer = makeNodeSigner(Buffer.from(state.connect_key, 'base64'));
  const x = Buffer.from(signer.publicKeyRaw).toString('base64url');
  const tenant: { product_tenant_id: string; display_name?: string } = { product_tenant_id: config.tenantId ?? 'main' };
  if (config.tenantName) tenant.display_name = config.tenantName;
  const redeemed = await clientOf(config, null).connect.redeem(
    {
      code,
      kind: 'app',
      product,
      version: config.version,
      install_source: 'self-hosted',
      public_jwk: { kty: 'OKP', crv: 'Ed25519', x },
      tenant,
    },
    createHash('sha256').update(`redeem|${product}|${signer.kid}`).digest('hex'),
  );
  const linkId = redeemed.link?.id ?? null;
  writeState(config.statePath, {
    ...state,
    kid: redeemed.kid,
    instance_id: redeemed.instance_id,
    status: redeemed.status,
    link_id: linkId,
  });
  return { instanceId: redeemed.instance_id, status: redeemed.status, linkId, reused: false };
}

/**
 * The client of the connected App. Keep one per process: it holds the instance token and reuses it
 * until it expires.
 */
export function connectedClient(config: AppConfig): EverPlatformClient {
  const state = readState(config.statePath);
  if (!state?.instance_id) throw new Error('not connected yet: run `connect` with EVER_CONNECT_CODE first');
  return clientOf(config, state);
}

/** One heartbeat. Above one a minute the platform answers 429: that is reported, not thrown. */
export async function heartbeat(config: AppConfig, client: EverPlatformClient = connectedClient(config)): Promise<Heartbeat> {
  try {
    const ack = await client.instances.heartbeat({ version: config.version });
    return { recorded: ack.recorded, serverTime: ack.server_time };
  } catch (error) {
    if (error instanceof ProblemError && error.status === 429) return { recorded: false, retryAfterS: error.retryAfterS ?? 60 };
    throw error;
  }
}

/** What the platform knows of this App's connection (`GET /v1/instances/me`). */
export async function self(config: AppConfig, client: EverPlatformClient = connectedClient(config)) {
  const me = await client.instances.self();
  return {
    instanceId: me.instance.id,
    product: me.instance.product,
    kind: me.instance.kind,
    status: me.instance.status,
    lastSeenAt: me.instance.last_seen_at ?? null,
    links: me.tenant_links.map((l) => ({ id: l.id, org: l.org_id, state: l.state })),
  };
}

/** The seconds between two heartbeats: at least the platform's minimum, by default its own cadence. */
export function heartbeatEvery(raw: string | undefined): number {
  const min = CONSTANTS.heartbeat_min_interval_s;
  const asked = raw === undefined || raw === '' ? CONSTANTS.heartbeat_interval_s : Number(raw);
  if (!Number.isInteger(asked) || asked < min)
    throw new TypeError(`EVER_HEARTBEAT_INTERVAL_S is a whole number of seconds, at least ${min}`);
  return asked;
}
