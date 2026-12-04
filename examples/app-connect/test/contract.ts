// A fetch that hands every request to the real fetch and checks each answer against the platform's
// published contract (the operation's response schema for that status). It keeps the operation,
// the status and the findings only: never a body, so no token or key is held.
import { OPERATIONS } from '@ever-co/connect-sdk';
// @ts-expect-error: a plain ES module of this repository (no type declarations).
import { validateResponse } from 'ever-mock-platform/validate';

export interface CheckedAnswer {
  readonly operationId: string;
  readonly status: number;
  readonly errors: readonly unknown[];
}

const routes = Object.values(OPERATIONS).map((op) => ({
  id: op.id,
  method: op.method,
  path: new RegExp(`${op.path.replace(/\{[^}]+\}/g, '[^/]+')}$`),
}));

/** The operation a request was, by its method and path. */
function operationOf(method: string, url: string): string {
  const path = new URL(url).pathname;
  return routes.find((r) => r.method === method && r.path.test(path))?.id ?? `unknown ${method} ${path}`;
}

/** A fetch for the client option `fetch`; `answers` receives one entry per answer. */
export function checkingFetch(answers: CheckedAnswer[], inner: typeof globalThis.fetch = globalThis.fetch): typeof globalThis.fetch {
  return (async (input: string | URL | Request, init?: RequestInit) => {
    const res = await inner(input, init);
    const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
    const operationId = operationOf((init?.method ?? 'GET').toUpperCase(), url);
    const text = await res.clone().text();
    let body: unknown = null;
    try {
      body = text ? JSON.parse(text) : null;
    } catch {
      body = text;
    }
    const errors = operationId.startsWith('unknown ')
      ? ['not an operation of the contract']
      : (validateResponse(operationId, res.status, body) as { errors: unknown[] }).errors;
    answers.push({ operationId, status: res.status, errors });
    return res;
  }) as typeof globalThis.fetch;
}
