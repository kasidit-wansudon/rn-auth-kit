import { Platform } from 'react-native';
import * as Keychain from 'react-native-keychain';
import { keychainStore } from '../src/keychain';

// The enums are the real ones; only the calls into native code are replaced.
jest.mock('react-native-keychain', () => ({
  ...jest.requireActual('react-native-keychain/src/enums'),
  setGenericPassword: jest.fn(async () => ({})),
  getGenericPassword: jest.fn(),
  resetGenericPassword: jest.fn(async () => true),
}));

const get = jest.mocked(Keychain.getGenericPassword);
const set = jest.mocked(Keychain.setGenericPassword);
const store = keychainStore({ service: 'app', prompt: { title: 'Open sesame' } });

afterEach(() => jest.replaceProperty(Platform, 'OS', 'ios'));

test('a guarded value is written so that only reading asks for the finger', async () => {
  await store.set('refresh-token', 'secret', true);
  expect(set).toHaveBeenLastCalledWith('refresh-token', 'secret', {
    service: 'app.refresh-token',
    accessible: 'AccessibleWhenUnlockedThisDeviceOnly',
    accessControl: 'BiometryCurrentSet',
    storage: 'KeystoreRSAECB',
  });
  get.mockResolvedValueOnce({ service: '', storage: 'keychain', username: 'x', password: 'secret' });
  expect(await store.get('refresh-token', true)).toBe('secret');
  expect(get).toHaveBeenLastCalledWith({
    service: 'app.refresh-token',
    authenticationPrompt: { title: 'Open sesame' },
  });
});

test('an ordinary value never asks', async () => {
  await store.set('profile', '{}', false);
  expect(set.mock.lastCall![2]).toEqual({
    service: 'app.profile',
    accessible: 'AccessibleWhenUnlockedThisDeviceOnly',
    storage: 'KeystoreAESGCM_NoAuth',
  });
});

test('Android cannot guard a long token, and says so instead of failing inside the Keystore', async () => {
  const long = 'x'.repeat(246);
  await store.set('refresh-token', long, true);
  jest.replaceProperty(Platform, 'OS', 'android');
  await expect(store.set('refresh-token', long, true)).rejects.toMatchObject({ code: 'setup' });
  await store.set('refresh-token', long.slice(1), true);
  await store.set('refresh-token', long, false);
});

test('tells a closed prompt from a lost key and from a real failure', async () => {
  const fail = (code: string) => get.mockRejectedValueOnce(Object.assign(new Error(code), { code }));
  fail('E_AUTH_CANCELED');
  await expect(store.get('t', true)).rejects.toMatchObject({ name: 'AuthError', code: 'cancelled' });
  fail('E_AUTH_INVALIDATED');
  expect(await store.get('t', true)).toBeNull();
  get.mockResolvedValueOnce(false);
  expect(await store.get('t', true)).toBeNull();
  fail('E_BIOMETRIC_LOCKOUT');
  await expect(store.get('t', true)).rejects.toMatchObject({ code: 'E_BIOMETRIC_LOCKOUT' });
});
