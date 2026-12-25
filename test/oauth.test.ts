import { google, type OpenAuthSession } from '../src/oauth';
import { phone } from './setup';

const provider = google({ clientId: 'client-1', redirectUri: 'com.example.app:/oauth' });

async function login(browser: (url: string, approve: () => string) => Awaited<ReturnType<OpenAuthSession>>) {
  const seen: string[] = [];
  const all = await phone({
    openAuthSession: async (url) => {
      seen.push(url);
      return browser(url, () => all.backend.approveInBrowser(url, 'ben@example.com'));
    },
  });
  await all.auth.signOut();
  all.requests.length = 0;
  return { ...all, seen, result: all.auth.signInWith(provider) };
}

test('a whole login; the backend checks verifier, redirect and nonce', async () => {
  const { auth, result, seen } = await login((_, approve) => ({ type: 'success', url: approve() }));
  expect(await result).toMatchObject({ email: 'ben@example.com' });
  expect((await auth.fetch('/me')).status).toBe(200);

  const url = new URL(seen[0]!);
  expect(url.origin + url.pathname).toBe('https://accounts.google.com/o/oauth2/v2/auth');
  expect(Object.fromEntries(url.searchParams)).toMatchObject({
    response_type: 'code',
    client_id: 'client-1',
    redirect_uri: 'com.example.app:/oauth',
    scope: 'openid email profile',
    code_challenge_method: 'S256',
    code_challenge: expect.stringMatching(/^[\w-]{43}$/),
    state: expect.stringMatching(/^[\w-]{43}$/),
  });
});

test('state, nonce and challenge are new every time', async () => {
  const { auth, result, seen } = await login(() => ({ type: 'cancel' }));
  await expect(result).rejects.toMatchObject({ code: 'cancelled' });
  await auth.signInWith(provider).catch(() => {});
  for (const key of ['state', 'nonce', 'code_challenge']) {
    const [a, b] = seen.map((url) => new URL(url).searchParams.get(key));
    expect(a).not.toBe(b);
  }
});

test.each<[string, (good: string) => string, string]>([
  ['another state', (url) => url.replace('state=', 'state=x'), 'oauth'],
  ['no state, but an error', () => 'com.example.app:/oauth?error=access_denied', 'oauth'],
  ['another address', (url) => url.replace('/oauth?', '/oauth-evil?x&'), 'oauth'],
  ['two codes', (url) => `${url}&code=x`, 'oauth'],
  ['no code', (url) => url.replace(/code=\w+&/, ''), 'oauth'],
  ['the user said no', (url) => url.replace(/code=\w+/, 'error=access_denied'), 'cancelled'],
  ['provider error', (url) => url.replace(/code=\w+/, 'error=server_error'), 'oauth'],
])('nothing is sent to the backend: %s', async (_name, change, code) => {
  const { auth, result, requests } = await login((_, approve) => ({ type: 'success', url: change(approve()) }));
  await expect(result).rejects.toMatchObject({ code });
  expect(requests).toEqual([]);
  expect(auth.getState().status).toBe('signedOut');
});

test('a stolen code is worthless without the verifier', async () => {
  let code = '';
  const { result, backend } = await login((_, approve) => {
    const url = approve();
    code = /code=(\w+)/.exec(url)![1]!;
    return { type: 'cancel' };
  });
  await result.catch(() => {});
  const body = JSON.stringify({ code, code_verifier: 'guess', redirect_uri: provider.redirectUri, nonce: '' });
  const answer = await backend.fetch('https://api.example.com/auth/oauth/google', { method: 'POST', body });
  expect(answer.status).toBe(400);
});

test('refuses to work without a secure random source', async () => {
  const original = Object.getOwnPropertyDescriptor(globalThis, 'crypto')!;
  Object.defineProperty(globalThis, 'crypto', { value: undefined, configurable: true });
  try {
    const { result } = await login((_, approve) => ({ type: 'success', url: approve() }));
    await expect(result).rejects.toMatchObject({ code: 'setup' });
  } finally {
    Object.defineProperty(globalThis, 'crypto', original);
  }
});
