import type { SecretStore } from '../src/auth';
import { AuthError } from '../src/tokens';

/** Stands in for keychain and fingerprint sensor. Everything in it is readable: tests and example only. */
export function memoryStore(entries = new Map<string, { value: string; guarded: boolean }>()) {
  const phone = {
    entries,
    /** What the person in front of the phone does when the prompt appears. */
    finger: 'right' as 'right' | 'cancel' | 'enrolled another one',
    prompts: 0,
  };
  const store: SecretStore = {
    async get(key) {
      const entry = entries.get(key);
      if (!entry?.guarded) return entry?.value ?? null;
      phone.prompts += 1;
      if (phone.finger === 'cancel') throw new AuthError('cancelled', 'cancelled');
      return phone.finger === 'right' ? entry.value : null;
    },
    async set(key, value, guarded) {
      entries.set(key, { value, guarded });
    },
    async remove(key) {
      entries.delete(key);
    },
  };
  return { store, phone };
}
