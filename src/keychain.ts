import { Platform } from 'react-native';
import * as Keychain from 'react-native-keychain';
import type { SecretStore } from './auth';
import { AuthError } from './tokens';

/** RSA with PKCS#1 padding and a 2048 bit key cannot encrypt more. */
const ANDROID_GUARDED_LIMIT = 245;

export type KeychainOptions = {
  /** Prefix of the entries. Default "auth". */
  service?: string;
  /** Text of the fingerprint prompt. */
  prompt?: { title: string; subtitle?: string; description?: string; cancel?: string };
};

/** Keychain on iOS, Keystore on Android, through react-native-keychain. */
export function keychainStore({ service = 'auth', prompt }: KeychainOptions = {}): SecretStore {
  const entry = (key: string) => `${service}.${key}`;

  return {
    async get(key, guarded) {
      try {
        const found = await Keychain.getGenericPassword({
          service: entry(key),
          ...(guarded && { authenticationPrompt: prompt ?? { title: 'Unlock' } }),
        });
        return found ? found.password : null;
      } catch (error) {
        const { code } = error as { code?: string };
        if (code === Keychain.ERROR_CODE.AUTH_CANCELED || code === Keychain.ERROR_CODE.BIOMETRIC_TIMEOUT) {
          throw new AuthError('cancelled', 'The prompt was closed');
        }
        if (code === Keychain.ERROR_CODE.AUTH_INVALIDATED) return null;
        throw error;
      }
    },

    async set(key, value, guarded) {
      if (guarded && Platform.OS === 'android' && value.length > ANDROID_GUARDED_LIMIT) {
        throw new AuthError(
          'setup',
          `The refresh token has ${value.length} characters; Android can guard ${ANDROID_GUARDED_LIMIT}`,
        );
      }
      await Keychain.setGenericPassword(key, value, {
        service: entry(key),
        // Never in a backup or on another phone.
        accessible: Keychain.ACCESSIBLE.WHEN_UNLOCKED_THIS_DEVICE_ONLY,
        ...(guarded
          ? {
              accessControl: Keychain.ACCESS_CONTROL.BIOMETRY_CURRENT_SET,
              // The library's default (AES) asks for the fingerprint for writing too, which would
              // be at every token rotation. RSA writes with the public key and asks only for reading.
              storage: Keychain.STORAGE_TYPE.RSA,
            }
          : { storage: Keychain.STORAGE_TYPE.AES_GCM_NO_AUTH }),
      });
    },

    async remove(key) {
      await Keychain.resetGenericPassword({ service: entry(key) });
    },
  };
}

/** What to offer in the settings: 'FaceID', 'Fingerprint', … or null if nothing is set up. */
export const biometryType = () => Keychain.getSupportedBiometryType();
