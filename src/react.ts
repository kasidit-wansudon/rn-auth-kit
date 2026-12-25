import { useEffect, useSyncExternalStore } from 'react';
import { AppState } from 'react-native';
import type { Auth, AuthState } from './auth';

export function useAuthState(auth: Auth): AuthState {
  return useSyncExternalStore(auth.subscribe, auth.getState);
}

/**
 * Starts the session and closes it when the app comes back after `lockAfterMs` in the background.
 * Without `lockAfterMs` it only checks whether the session has run out meanwhile.
 */
export function useAuthLifecycle(auth: Auth, { lockAfterMs }: { lockAfterMs?: number } = {}) {
  useEffect(() => {
    void auth.start();
  }, [auth]);

  useEffect(() => {
    let leftAt: number | null = null;
    const subscription = AppState.addEventListener('change', (next) => {
      if (next === 'background') {
        // Android shows the PIN screen as another app. That is not leaving, and locking
        // here would undo the unlock that is just happening.
        leftAt = auth.isUnlocking() ? null : Date.now();
        return;
      }
      if (next !== 'active') return;
      void auth.start(); // does something only if the keychain could not be read the first time
      if (leftAt !== null) {
        const away = Date.now() - leftAt;
        leftAt = null;
        // Negative: somebody turned the clock back.
        if (lockAfterMs !== undefined && (away >= lockAfterMs || away < 0)) auth.lock();
        auth.checkExpiry();
      }
    });
    return () => subscription.remove();
  }, [auth, lockAfterMs]);
}
