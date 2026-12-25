import { memoryStore } from '../dev/memory-store';
import { createAuth, type SecretStore } from '../src/auth';
import { anna, BASE, gate, lostAnswer, phone, settle } from './setup';

afterEach(() => {
  jest.restoreAllMocks();
  jest.useRealTimers();
});

describe('refresh token rotation', () => {
  test('many requests with a dead access token share one refresh', async () => {
    const { auth, backend, count } = await phone();
    backend.leewayMs = 0;
    backend.expireAccessTokens();
    const answers = await Promise.all(Array.from({ length: 8 }, () => auth.fetch('/me')));
    expect(answers.map((a) => a.status)).toEqual(Array(8).fill(200));
    expect(count('/auth/refresh')).toBe(1);
  });

  test('a 401 that arrives after somebody else refreshed uses the new token', async () => {
    const { auth, backend, net, count } = await phone();
    const slow = gate();
    let first = true;
    net.intercept = (path, pass) => {
      if (path !== '/me' || !first) return undefined;
      first = false;
      return pass().then(async (answer) => (await slow.passed, answer));
    };
    backend.expireAccessTokens();
    const late = auth.fetch('/me');
    await settle();
    expect((await auth.fetch('/me')).status).toBe(200);
    slow.open();
    expect((await late).status).toBe(200);
    expect(count('/auth/refresh')).toBe(1);
  });

  test('refreshes before the token runs out, not after the server complains', async () => {
    const { auth, requests } = await phone();
    const now = Date.now();
    jest.spyOn(Date, 'now').mockReturnValue(now + 300_000 - 29_000);
    await auth.fetch('/me');
    expect(requests.map((r) => r.path)).toEqual(['/auth/refresh', '/me']);
  });

  test('the new refresh token is on disk before anybody can use the new access token', async () => {
    const written = gate();
    const memory = memoryStore();
    let slow = false;
    const store: SecretStore = {
      ...memory.store,
      set: async (...args) => {
        if (slow) await written.passed;
        await memory.store.set(...args);
      },
    };
    const { auth, backend, count } = await phone({ store });
    const old = memory.phone.entries.get('refresh-token')!.value;
    slow = true;
    backend.expireAccessTokens();
    const request = auth.fetch('/me');
    await settle();
    expect(count('/auth/refresh')).toBe(1);
    expect(count('/me')).toBe(1);
    written.open();
    expect((await request).status).toBe(200);
    expect(memory.phone.entries.get('refresh-token')!.value).not.toBe(old);
  });

  test('a lost answer to a refresh does not log the user out', async () => {
    const { auth, backend, net } = await phone();
    backend.expireAccessTokens();
    net.intercept = (path, pass) => (path === '/auth/refresh' ? lostAnswer(path, pass) : undefined);
    await expect(auth.fetch('/me')).rejects.toMatchObject({ code: 'network' });
    expect(auth.getState().status).toBe('signedIn');
    net.intercept = undefined;
    expect((await auth.fetch('/me')).status).toBe(200);
  });

  test.each([
    ['a broken server', 503, '{"error":"down"}'],
    ['a hotel login page', 200, '<html>Welcome</html>'],
    ['a proxy that says no', 403, 'Forbidden'],
  ])('%s does not log the user out', async (_name, status, body) => {
    const { auth, backend, net, device } = await phone();
    backend.expireAccessTokens();
    net.intercept = async (path, pass) => (path === '/auth/refresh' ? new Response(body, { status }) : pass());
    await expect(auth.fetch('/me')).rejects.toMatchObject({ code: 'server', status });
    expect(auth.getState().status).toBe('signedIn');
    expect(device.entries.size).toBe(2);
  });

  test('a refused refresh token ends the session and leaves nothing behind', async () => {
    const { auth, backend, device } = await phone();
    backend.endAllSessions();
    backend.expireAccessTokens();
    await expect(auth.fetch('/me')).rejects.toMatchObject({ code: 'signed_out' });
    expect(auth.getState()).toEqual({ status: 'signedOut', reason: 'expired' });
    expect(device.entries.size).toBe(0);
  });

  test('does not repeat a request more than once', async () => {
    const { auth, net, count } = await phone();
    net.intercept = async (path, pass) => (path === '/me' ? new Response(null, { status: 401 }) : pass());
    expect((await auth.fetch('/me')).status).toBe(401);
    expect(count('/me')).toBe(2);
  });

  test('a refresh that never answers is given up', async () => {
    const { launch, backend } = await phone();
    const auth = await launch({
      timeoutMs: 20,
      fetch: (input, init) =>
        String(input).endsWith('/refresh')
          ? new Promise((_, reject) => init!.signal!.addEventListener('abort', () => reject(new Error('aborted'))))
          : backend.fetch(input, init),
    });
    await expect(auth.fetch('/me')).rejects.toMatchObject({ code: 'network', message: 'No answer in time' });
  });

  test('nor one that sends its headers and then nothing more', async () => {
    const { launch, backend } = await phone();
    const auth = await launch({
      timeoutMs: 20,
      fetch: async (input, init) => {
        if (!String(input).endsWith('/refresh')) return backend.fetch(input, init);
        const body = new ReadableStream({
          start: (stream) => init!.signal!.addEventListener('abort', () => stream.error(new Error('aborted'))),
        });
        return new Response(body as never, { status: 200 });
      },
    });
    await expect(auth.fetch('/me')).rejects.toMatchObject({ code: 'network', message: 'No answer in time' });
    expect(auth.getState().status).toBe('signedIn');
  });

  test('works with a server that does not rotate', async () => {
    const { store } = memoryStore();
    const answers = [{ access_token: 'a1', refresh_token: 'r1', expires_in: 1 }, { access_token: 'a2', expires_in: 900 }];
    const auth = createAuth({
      baseUrl: BASE,
      store,
      fetch: async () => new Response(JSON.stringify(answers.shift())),
    });
    await auth.start();
    await auth.signIn(anna);
    expect(await auth.getAccessToken()).toBe('a2');
    expect(await store.get('refresh-token', false)).toBe('r1');
  });
});

describe('late answers', () => {
  test('logout during a refresh: the new token is revoked and never written', async () => {
    const { auth, backend, net, device } = await phone();
    backend.expireAccessTokens();
    const slow = gate();
    net.intercept = async (path, pass) => {
      const answer = await pass();
      if (path === '/auth/refresh') await slow.passed;
      return answer;
    };
    const request = auth.fetch('/me').catch((error) => error.code);
    await settle();
    await auth.signOut();
    slow.open();
    expect(await request).toBe('signed_out');
    await settle();
    expect(auth.getState()).toEqual({ status: 'signedOut', reason: 'user' });
    expect(device.entries.size).toBe(0);
    expect(backend.liveSessions()).toBe(0);
  });

  test('logout during a login wins, whatever the server answers later', async () => {
    const { auth, backend, net } = await phone();
    await auth.signOut();
    await settle();
    const slow = gate();
    net.intercept = async (path, pass) => {
      const answer = await pass();
      if (path === '/auth/login') await slow.passed;
      return answer;
    };
    const login = auth.signIn(anna).catch((error) => error.code);
    await settle();
    await auth.signOut();
    slow.open();
    expect(await login).toBe('cancelled');
    await settle();
    expect(auth.getState().status).toBe('signedOut');
    expect(backend.liveSessions()).toBe(0);
  });

  test('nor does the refused refresh of the previous user', async () => {
    const { auth, backend, net } = await phone();
    backend.expireAccessTokens();
    const slow = gate();
    net.intercept = async (path, pass) => {
      if (path !== '/auth/refresh') return pass();
      await slow.passed;
      return new Response('{}', { status: 401 });
    };
    const old = auth.fetch('/me').catch((error) => error.code);
    await settle();
    await auth.register({ email: 'ben@example.com', password: 'x' });
    slow.open();
    expect(await old).toBe('signed_out');
    expect(auth.getState()).toMatchObject({ status: 'signedIn', user: { email: 'ben@example.com' } });
    await settle();
    expect(backend.liveSessions()).toBe(1); // the login ended the session it replaced
  });

  test('a session that ends by itself does not cancel the login that is running', async () => {
    const { auth, backend, net } = await phone();
    backend.endAllSessions();
    backend.expireAccessTokens();
    const slow = gate();
    net.intercept = async (path, pass) => {
      if (path === '/auth/login') await slow.passed;
      return pass();
    };
    const login = auth.signIn(anna);
    await expect(auth.fetch('/me')).rejects.toMatchObject({ code: 'signed_out' });
    expect(auth.getState()).toMatchObject({ status: 'signedOut', reason: 'expired' });
    slow.open();
    expect(await login).toMatchObject({ email: anna.email });
    expect(auth.getState().status).toBe('signedIn');
  });

  test('the 401 of the previous user does not touch the session of the next one', async () => {
    const { auth, net, count } = await phone();
    const slow = gate();
    net.intercept = async (path, pass) => {
      if (path !== '/me') return pass();
      await slow.passed;
      return new Response(null, { status: 401 });
    };
    const old = auth.fetch('/me');
    await settle();
    await auth.signOut();
    await auth.register({ email: 'ben@example.com', password: 'x' });
    slow.open();
    expect((await old).status).toBe(401);
    expect(count('/auth/refresh')).toBe(0);
    expect(auth.getState()).toMatchObject({ status: 'signedIn', user: { email: 'ben@example.com' } });
  });

  test('a slow keychain write cannot bring a session back after logout', async () => {
    const memory = memoryStore();
    const slowStore: SecretStore = {
      ...memory.store,
      set: async (...args) => {
        await new Promise((resolve) => setTimeout(resolve, 15));
        await memory.store.set(...args);
      },
    };
    const { auth } = await phone({ store: slowStore });
    const login = auth.signIn(anna);
    while (auth.getState().status !== 'signedIn') await settle();
    await settle();
    await auth.signOut();
    await login;
    expect(memory.phone.entries.size).toBe(0);
  });
});

describe('start and end', () => {
  test('starts without a connection and keeps the user', async () => {
    const { launch, net } = await phone();
    net.intercept = async () => {
      throw new TypeError('offline');
    };
    const auth = await launch();
    expect(auth.getState()).toMatchObject({ status: 'signedIn', user: { email: anna.email } });
    await expect(auth.fetch('/me')).rejects.toMatchObject({ code: 'network' });
    expect(auth.getState().status).toBe('signedIn');
  });

  test('a keychain that cannot be read yet does not cost the session', async () => {
    const memory = memoryStore();
    let phoneLocked = false;
    const store: SecretStore = {
      ...memory.store,
      get: (...args) =>
        phoneLocked ? Promise.reject(new Error('interaction not allowed')) : memory.store.get(...args),
    };
    const { launch } = await phone({ store });
    // iOS starts the app for a push while the phone is in a pocket.
    phoneLocked = true;
    const auth = await launch();
    expect(auth.getState()).toEqual({ status: 'signedOut', reason: null });
    await auth.start();
    expect(auth.getState().status).toBe('signedOut');
    phoneLocked = false;
    await auth.start();
    expect(auth.getState()).toMatchObject({ status: 'signedIn', user: { email: anna.email } });
  });

  test('after a login start() leaves the new session alone, even if the first read failed', async () => {
    const memory = memoryStore();
    let broken = true;
    const store: SecretStore = {
      ...memory.store,
      get: (...args) => (broken ? Promise.reject(new Error('locked')) : memory.store.get(...args)),
    };
    const { auth, count } = await phone({ store });
    broken = false;
    await auth.start();
    await auth.fetch('/me');
    expect(count('/auth/refresh')).toBe(0);
  });

  test('a session that ran out while the app was closed is gone at the start', async () => {
    const { launch, device } = await phone();
    const now = Date.now();
    jest.spyOn(Date, 'now').mockReturnValue(now + 31 * 86_400_000);
    const auth = await launch();
    expect(auth.getState()).toEqual({ status: 'signedOut', reason: 'expired' });
    expect(device.entries.size).toBe(0);
  });

  test('logs out at the end of the session, also when that is further away than a timer can count', async () => {
    jest.useFakeTimers({ doNotFake: ['setImmediate'] });
    const { auth } = await phone();
    jest.advanceTimersByTime(29 * 86_400_000);
    expect(auth.getState().status).toBe('signedIn');
    jest.advanceTimersByTime(86_400_000);
    expect(auth.getState()).toEqual({ status: 'signedOut', reason: 'expired' });
  });

  test('a wrong password leaves an existing session alone', async () => {
    const { auth } = await phone();
    await expect(auth.signIn({ ...anna, password: 'no' })).rejects.toMatchObject({
      code: 'invalid_credentials',
      status: 401,
    });
    expect((await auth.fetch('/me')).status).toBe(200);
  });

  test('a broken keychain is reported and the user can work on', async () => {
    const onStoreError = jest.fn();
    const store: SecretStore = {
      get: async () => null,
      set: async () => {
        throw new Error('keychain is full');
      },
      remove: async () => {},
    };
    const { auth } = await phone({ store, onStoreError });
    expect(onStoreError).toHaveBeenCalledWith(new Error('keychain is full'));
    expect((await auth.fetch('/me')).status).toBe(200);
  });
});

describe('who gets the access token', () => {
  test.each([
    'https://api.example.com.evil.net/me',
    'https://api.example.com@evil.net/me',
    'https://api.example.com\\@evil.net/me',
    'https://api.example.com:8443/me',
    'http://api.example.com/me',
    'https://evil.net/https://api.example.com/',
    '.evil.net/me',
  ])('not %s', async (url) => {
    const { auth, requests } = await phone();
    await expect(auth.fetch(url)).rejects.toMatchObject({ code: 'setup' });
    expect(requests).toEqual([]);
  });

  test('the API by path or full address, and origins on the list', async () => {
    const { launch, requests } = await phone();
    const auth = await launch({ trustedOrigins: ['https://files.example.com/upload'] });
    await auth.fetch('/me');
    await auth.fetch('HTTPS://API.example.com:443/me?x=1');
    await auth.fetch('https://files.example.com/a', { headers: { 'x-own': '1' } });
    const bearer = expect.stringMatching(/^Bearer ey/);
    expect(requests.slice(1).map((r) => r.authorization)).toEqual([bearer, bearer, bearer]);
  });

  test('body and headers survive the repetition', async () => {
    const { auth, backend } = await phone();
    backend.expireAccessTokens();
    const answer = await auth.fetch('/echo', { method: 'POST', body: '{"a":1}' });
    expect(await answer.json()).toEqual({ a: 1 });
  });
});
