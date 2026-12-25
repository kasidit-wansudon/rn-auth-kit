import { DevBackend } from '../dev/backend';
import { memoryStore } from '../dev/memory-store';
import { createAuth, type Auth, type AuthOptions } from '../src/auth';

export const BASE = 'https://api.example.com';
export const anna = { email: 'anna@example.com', password: 'correct horse' };

const apps: Auth[] = [];
/** Ends all sessions, because each has a timer for its end. */
afterEach(async () => {
  await Promise.all(apps.splice(0).map((auth) => auth.signOut()));
});

export type Intercept = (
  path: string,
  pass: () => Promise<Response>,
) => Promise<Response> | undefined;

/** A phone with one account on a backend. `net.intercept` can delay, drop or replace answers. */
export async function phone(overrides: Partial<AuthOptions> = {}) {
  const backend = new DevBackend();
  const { store, phone: device } = memoryStore();
  const net: { intercept?: Intercept } = {};
  const requests: Array<{ path: string; authorization: string | null }> = [];

  const launch = async (more: Partial<AuthOptions> = {}) => {
    const auth = createAuth({
      baseUrl: BASE,
      store,
      fetch: async (input, init) => {
        const path = String(input).replace(BASE, '');
        requests.push({ path, authorization: new Headers(init?.headers).get('authorization') });
        const pass = () => backend.fetch(input, init);
        return (await net.intercept?.(path, pass)) ?? pass();
      },
      ...overrides,
      ...more,
    });
    apps.push(auth);
    await auth.start();
    return auth;
  };

  const auth = await launch();
  await auth.register(anna);
  requests.length = 0;
  const count = (path: string) => requests.filter((r) => r.path === path).length;
  return { auth, backend, device, store, net, requests, count, launch };
}

export function gate() {
  let open = () => {};
  const passed = new Promise<void>((resolve) => (open = resolve));
  return { open, passed };
}

/** Lets everything run that does not wait for a timer or a gate. */
export const settle = () => new Promise<void>((resolve) => setImmediate(resolve));

export const lostAnswer = async (_: string, pass: () => Promise<Response>) => {
  await pass();
  throw new TypeError('Network request failed');
};
