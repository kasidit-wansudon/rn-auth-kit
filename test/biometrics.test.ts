import { memoryStore } from '../dev/memory-store';
import type { SecretStore } from '../src/auth';
import { gate, phone, settle } from './setup';

async function locked() {
  const all = await phone();
  await all.auth.setBiometricLock(true);
  return { ...all, auth: await all.launch() };
}

test('after a restart nothing works until the finger does', async () => {
  const { auth, device, requests } = await locked();
  requests.length = 0;
  expect(auth.getState()).toMatchObject({ status: 'locked', user: { email: 'anna@example.com' } });
  await expect(auth.fetch('/me')).rejects.toMatchObject({ code: 'locked' });
  expect(requests).toEqual([]);
  expect(device.prompts).toBe(0);

  expect(await auth.unlock()).toBe(true);
  expect((await auth.fetch('/me')).status).toBe(200);
});

test('cancelling keeps the lock, and it can be tried again', async () => {
  const { auth, device } = await locked();
  device.finger = 'cancel';
  expect(await auth.unlock()).toBe(false);
  expect(auth.getState().status).toBe('locked');
  device.finger = 'right';
  expect(await auth.unlock()).toBe(true);
});

test('two calls show one prompt', async () => {
  const { auth, device } = await locked();
  expect(await Promise.all([auth.unlock(), auth.unlock()])).toEqual([true, true]);
  expect(device.prompts).toBe(1);
});

test('a newly enrolled finger ends the session instead of opening it', async () => {
  const { auth, device } = await locked();
  device.finger = 'enrolled another one';
  expect(await auth.unlock()).toBe(false);
  expect(auth.getState()).toEqual({ status: 'signedOut', reason: 'biometrics_changed' });
  expect(device.entries.size).toBe(0);
});

test('rotation keeps the token guarded and does not ask for the finger', async () => {
  const { auth, backend, device } = await locked();
  await auth.unlock();
  backend.expireAccessTokens();
  await auth.fetch('/me');
  expect(device.prompts).toBe(1);
  expect(device.entries.get('refresh-token')!.guarded).toBe(true);
});

test('locking during a refresh still saves the new token, otherwise unlocking would find a used one', async () => {
  const { auth, backend, net, device } = await locked();
  await auth.unlock();
  backend.leewayMs = 0;
  backend.expireAccessTokens();
  const slow = gate();
  net.intercept = async (path, pass) => {
    const answer = await pass();
    if (path === '/auth/refresh') await slow.passed;
    return answer;
  };
  const before = device.entries.get('refresh-token')!.value;
  const request = auth.fetch('/me').catch((error) => error.code);
  await settle();
  auth.lock();
  const unlocking = auth.unlock();
  slow.open();
  expect(await request).toBe('locked');
  expect(await unlocking).toBe(true);
  expect(device.entries.get('refresh-token')!.value).not.toBe(before);
  await new Promise((resolve) => setTimeout(resolve, 5));
  expect((await auth.fetch('/me')).status).toBe(200);
});

test('locking while the new token is being written: nobody gets the access token any more', async () => {
  const memory = memoryStore();
  const writing = gate();
  let slow = false;
  const store: SecretStore = {
    ...memory.store,
    set: async (...args) => {
      if (slow) await writing.passed;
      await memory.store.set(...args);
    },
  };
  const { auth, backend, count } = await phone({ store });
  await auth.setBiometricLock(true);
  backend.expireAccessTokens();
  slow = true;
  const request = auth.fetch('/me').catch((error) => error.code);
  await settle();
  auth.lock();
  writing.open();
  expect(await request).toBe('locked');
  expect(count('/me')).toBe(1);
  expect(auth.getState().status).toBe('locked');
  expect(await auth.unlock()).toBe(true);
  expect((await auth.fetch('/me')).status).toBe(200);
});

test('a session that ran out does not ask for the finger first', async () => {
  const { launch, device } = await locked();
  jest.spyOn(Date, 'now').mockReturnValue(Date.now() + 31 * 86_400_000);
  const auth = await launch();
  jest.restoreAllMocks();
  expect(auth.getState()).toEqual({ status: 'signedOut', reason: 'expired' });
  expect(device.prompts).toBe(0);
});

test('logout while the prompt is open wins', async () => {
  const memory = memoryStore();
  const prompt = gate();
  const store: SecretStore = {
    ...memory.store,
    get: async (key, guarded) => {
      const value = await memory.store.get(key, guarded);
      if (guarded) await prompt.passed;
      return value;
    },
  };
  const { auth: first, launch } = await phone({ store });
  await first.setBiometricLock(true);
  const auth = await launch();
  const unlocking = auth.unlock();
  await settle();
  const out = auth.signOut();
  prompt.open();
  await out;
  expect(await unlocking).toBe(false);
  expect(auth.getState()).toEqual({ status: 'signedOut', reason: 'user' });
  expect(memory.phone.entries.size).toBe(0);
});

test('lock() without a biometric lock does nothing: there would be no way back', async () => {
  const { auth } = await phone();
  auth.lock();
  expect(auth.getState().status).toBe('signedIn');
});

test('switching the lock on fails as a whole', async () => {
  const memory = memoryStore();
  const store: SecretStore = {
    ...memory.store,
    set: (key, value, guarded) =>
      guarded ? Promise.reject(new Error('no fingerprint enrolled')) : memory.store.set(key, value, guarded),
  };
  const { auth, launch } = await phone({ store });
  await expect(auth.setBiometricLock(true)).rejects.toThrow('no fingerprint enrolled');
  expect(auth.getState()).toMatchObject({ status: 'signedIn', biometricLock: false });
  expect((await launch()).getState().status).toBe('signedIn');
});

test('lock() before the token is behind the lock waits for the next time, and loses nothing', async () => {
  const memory = memoryStore();
  const writing = gate();
  const store: SecretStore = {
    ...memory.store,
    set: async (key, value, guarded) => {
      if (guarded) {
        await writing.passed;
        throw new Error('no fingerprint enrolled');
      }
      await memory.store.set(key, value, guarded);
    },
  };
  const { auth, launch } = await phone({ store });
  const switching = auth.setBiometricLock(true).catch((error) => error.message);
  await settle();
  auth.lock();
  expect(auth.getState().status).toBe('signedIn');
  writing.open();
  expect(await switching).toBe('no fingerprint enrolled');
  expect((await (await launch()).fetch('/me')).status).toBe(200);
});

test('logout while the lock is being switched on wins', async () => {
  const memory = memoryStore();
  const writing = gate();
  const store: SecretStore = {
    ...memory.store,
    set: async (key, value, guarded) => {
      if (guarded) await writing.passed;
      await memory.store.set(key, value, guarded);
    },
  };
  const { auth } = await phone({ store });
  const switching = auth.setBiometricLock(true);
  await settle();
  const out = auth.signOut();
  writing.open();
  await Promise.all([switching, out]);
  expect(auth.getState()).toEqual({ status: 'signedOut', reason: 'user' });
  expect(memory.phone.entries.size).toBe(0);
});

test('switching it off works without a prompt at the next start', async () => {
  const { auth, launch, device } = await locked();
  await auth.unlock();
  await auth.setBiometricLock(false);
  expect((await launch()).getState().status).toBe('signedIn');
  expect(device.prompts).toBe(1);
});
