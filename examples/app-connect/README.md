# Example: connect an App to Ever Platform

A minimal App that connects to Ever Platform with the Ever Connect SDK
([docs/apps.md](../../docs/apps.md) explains what a connected App is). It:

1. redeems the single-use connect code its organization minted for it (product `app:<app id>`,
   `kind: app`), with a connect key it makes for itself;
2. keeps that key and its Registry id in a state file (`.ever-connect/state.json` by default);
3. reports that it is alive with a heartbeat (at most one a minute is accepted), and can read what
   the platform knows of its connection.

After step 1 the App shows as **Connected** on the organization's Apps page on app.ever.co.

Every request goes through the SDK client ([`src/app.ts`](src/app.ts)), which checks each body
against the platform's contract before it is sent. Nothing the App prints holds the code, its key
or a token.

## Run it

Requirements: Node 22.18 or later (it runs the TypeScript sources directly) and this repository's
workspace (`pnpm install`, `pnpm run build` at the root).

1. On app.ever.co, as an owner or admin of the organization: **Apps**, **Add app**, then the App's
   **Connect**. The dialog shows the code (valid 15 minutes, used once) and the App's id.
2. Redeem it, from this folder:

   ```sh
   export EVER_APP_ID=<the App id>
   read -rs EVER_CONNECT_CODE && export EVER_CONNECT_CODE   # paste the code; it stays out of the shell history
   node src/main.ts connect
   unset EVER_CONNECT_CODE
   ```

   It prints one JSON line per step: `connected` (the instance id, `active`, the link id), then the
   first `heartbeat`. The Connect dialog turns to "Connected" by itself.
3. Keep it alive: `node src/main.ts run` sends a heartbeat now and then every
   `EVER_HEARTBEAT_INTERVAL_S` seconds (default one a day, at least 60). `node src/main.ts status`
   prints the connection as the platform sees it.

| Variable | Meaning |
|---|---|
| `EVER_PLATFORM_API_URL` | the API, default `https://api.ever.co` |
| `EVER_APP_ID` | the App's id (required) |
| `EVER_CONNECT_CODE` | the connect code, for the first `connect` only |
| `EVER_APP_VERSION` | the App's version, `major.minor.patch` (default `1.0.0`) |
| `EVER_APP_STATE` | the state file (default `.ever-connect/state.json`): the App's credential, keep it private and out of any repository |
| `EVER_APP_TENANT_ID`, `EVER_APP_TENANT_NAME` | the App's own id and name for the workspace it links (default `main`) |
| `EVER_HEARTBEAT_INTERVAL_S` | seconds between heartbeats for `run` |
| `EVER_PLATFORM_ISSUER` | only for a local mock platform (see below) |

To disconnect, use the App's row on app.ever.co; then delete the state file. A new connect needs a
new code.

## Test it

```sh
pnpm test
```

[`test/app.test.ts`](test/app.test.ts) runs the App against the mock platform
([docs/mock-platform.md](../../docs/mock-platform.md)): the redeem as `kind: app`, the link, the
state file, heartbeats and the one-a-minute answer, the documented rows of every call, and every
answer checked against the platform's published contract ([`test/contract.ts`](test/contract.ts)).

[`test/live.test.ts`](test/live.test.ts) runs the same steps against a real API and checks every
real answer against the same contract. It is skipped unless `EVER_LIVE_API_URL` and
`EVER_LIVE_APP_ID` are set, and it spends a real code on its first run, so it never runs in CI:

```sh
EVER_LIVE_API_URL=https://api.ever.co EVER_LIVE_APP_ID=<app id> EVER_LIVE_STATE=<a private path> \
EVER_LIVE_CONNECT_CODE=<the code, first run only> pnpm test
```

Against a mock started by hand (`ever-mock-platform --port 8080`), set
`EVER_PLATFORM_API_URL=http://127.0.0.1:8080` and `EVER_PLATFORM_ISSUER=https://mock-platform.test`
(the issuer its documents name).
