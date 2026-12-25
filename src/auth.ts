import { authorize, type OAuthProvider, type OpenAuthSession } from './oauth';
import { AuthError, readTokens, type TokenSet, type User } from './tokens';

/** Where secrets live between two starts of the app. `keychainStore()` is the real one. */
export interface SecretStore {
  /** Null if there is nothing (any more). A guarded value makes the system ask for the fingerprint. */
  get(key: string, guarded: boolean): Promise<string | null>;
  /** Must not ask the user anything: it also runs whenever the server rotates the refresh token. */
  set(key: string, value: string, guarded: boolean): Promise<void>;
  remove(key: string): Promise<void>;
}

export type SignOutReason =
  | 'user'
  /** The server refused the refresh token, or the session reached its end. */
  | 'expired'
  /** The fingerprints or faces on the device changed, so the system destroyed the key. */
  | 'biometrics_changed';

export type AuthState =
  | { status: 'starting' }
  | { status: 'signedOut'; reason: SignOutReason | null }
  | { status: 'locked'; user: User | null }
  | { status: 'signedIn'; user: User | null; biometricLock: boolean };

export type AuthOptions = {
  /** Requests go to `<baseUrl>/auth/login` and so on; `auth.fetch('/x')` goes to `<baseUrl>/x`. */
  baseUrl: string;
  store: SecretStore;
  /** Further origins that may receive the access token. The origin of `baseUrl` always may. */
  trustedOrigins?: string[];
  openAuthSession?: OpenAuthSession;
  fetch?: typeof fetch;
  /** Limit for login and refresh. Default 15 s. React Native itself has none on Android. */
  timeoutMs?: number;
  /** The keychain could not be written. The session goes on, but will not survive a restart. */
  onStoreError?: (error: unknown) => void;
};

type Session = {
  user: User | null;
  refreshToken: string;
  access: { token: string; expiresAt: number | null } | null;
  expiresAt: number | null;
  guarded: boolean;
  refreshing: Promise<string> | null;
};
type Profile = { user: User | null; expiresAt: number | null; guarded: boolean };

const TOKEN = 'refresh-token';
const PROFILE = 'profile';
/** An access token this close to its end may run out on the way to the server. */
const MARGIN_MS = 30_000;
const LONGEST_TIMER_MS = 2 ** 31 - 1;

export function createAuth(options: AuthOptions) {
  const { store, onStoreError = () => {}, timeoutMs = 15_000 } = options;
  const baseUrl = options.baseUrl.replace(/\/+$/, '');
  const trusted = new Set([baseUrl, ...(options.trustedOrigins ?? [])].map(originOf));
  if (trusted.has(null)) throw new AuthError('setup', 'baseUrl and trustedOrigins must be http(s) URLs');

  const listeners = new Set<() => void>();
  let state: AuthState = { status: 'starting' };
  /** The keychain could not be read, so `start()` may try once more. */
  let unread = false;
  /** Only set while signed in. Every login makes a new object, so old answers recognise that they are late. */
  let session: Session | null = null;
  let attempt = 0;
  let unlocking: Promise<boolean> | null = null;
  let deadline: ReturnType<typeof setTimeout> | undefined;
  let storing: Promise<unknown> = Promise.resolve();

  function setState(next: AuthState) {
    state = next;
    unread = false;
    for (const listener of [...listeners]) listener();
  }

  /** One after the other, in the order of the calls: a slow write must not come after a later delete. */
  function inStore<T>(work: () => Promise<T>): Promise<T> {
    const result = storing.then(work);
    storing = result.catch(() => {});
    return result;
  }

  function save(current: Session): Promise<void> {
    const { user, expiresAt, guarded, refreshToken } = current;
    const profile: Profile = { user, expiresAt, guarded };
    return inStore(async () => {
      await store.set(TOKEN, refreshToken, guarded);
      await store.set(PROFILE, JSON.stringify(profile), false);
    }).catch(onStoreError);
  }

  async function send(path: string, body: unknown): Promise<{ response: Response; answer: any }> {
    // All requests of the app wait behind a refresh, so it must not hang for ever.
    // That includes the body: headers may arrive and the rest never.
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const response = await (options.fetch ?? fetch)(`${baseUrl}/auth/${path}`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', accept: 'application/json' },
        body: JSON.stringify(body),
        signal: controller.signal,
      });
      const answer = await response.json().catch(() => null);
      if (controller.signal.aborted) throw new Error('aborted');
      return { response, answer };
    } catch (error) {
      throw new AuthError('network', controller.signal.aborted ? 'No answer in time' : String(error));
    } finally {
      clearTimeout(timer);
    }
  }

  async function requestTokens(path: string, body: unknown, refreshToken?: string): Promise<TokenSet> {
    const { response, answer } = await send(path, body);
    const { status } = response;
    if (status === 400 || status === 401) {
      throw new AuthError('invalid_credentials', answer?.error ?? 'Refused', status);
    }
    const tokens = response.ok ? readTokens(answer, Date.now(), refreshToken) : null;
    // A hotel login page also answers 200, but not with tokens.
    if (!tokens) throw new AuthError('server', answer?.error ?? `Unexpected answer (${status})`, status);
    return tokens;
  }

  /** Best effort: without a connection the token stays valid on the server until it expires. */
  function revoke(refreshToken: string) {
    send('logout', { refresh_token: refreshToken }).catch(() => {});
  }

  async function open(path: string, body: unknown, mine: number): Promise<User | null> {
    const tokens = await requestTokens(path, body);
    if (mine !== attempt) {
      revoke(tokens.refreshToken);
      throw new AuthError('cancelled', 'Another login or logout came first');
    }
    if (session) revoke(session.refreshToken);
    session = {
      user: tokens.user,
      refreshToken: tokens.refreshToken,
      access: { token: tokens.accessToken, expiresAt: tokens.accessExpiresAt },
      expiresAt: tokens.sessionExpiresAt,
      guarded: false,
      refreshing: null,
    };
    enter(session);
    await save(session);
    return tokens.user;
  }

  function enter(current: Session) {
    setState({ status: 'signedIn', user: current.user, biometricLock: current.guarded });
    // May end the session at once, so it comes last.
    watchDeadline(current.expiresAt);
  }

  function end(reason: SignOutReason): Promise<void> {
    session = null;
    clearTimeout(deadline);
    setState({ status: 'signedOut', reason });
    return inStore(async () => {
      await store.remove(TOKEN);
      await store.remove(PROFILE);
    }).catch(onStoreError);
  }

  function watchDeadline(expiresAt: number | null) {
    clearTimeout(deadline);
    if (expiresAt === null) return;
    const left = expiresAt - Date.now();
    if (left <= 0) void end('expired');
    // A longer timer would overflow and fire at once.
    else deadline = setTimeout(() => watchDeadline(expiresAt), Math.min(left, LONGEST_TIMER_MS));
  }

  /** All callers share one request: a rotating server treats a second use of the token as theft. */
  function refresh(current: Session): Promise<string> {
    current.refreshing ??= rotate(current).finally(() => {
      current.refreshing = null;
    });
    return current.refreshing;
  }

  async function rotate(current: Session): Promise<string> {
    const old = current.refreshToken;
    let tokens: TokenSet;
    try {
      tokens = await requestTokens('refresh', { refresh_token: old }, old);
    } catch (error) {
      if (error instanceof AuthError && error.code === 'invalid_credentials') {
        if (session === current) await end('expired');
        throw new AuthError('signed_out', 'The session has ended', error.status);
      }
      throw error;
    }

    current.refreshToken = tokens.refreshToken;
    current.user = tokens.user ?? current.user;
    current.expiresAt = tokens.sessionExpiresAt ?? current.expiresAt;
    current.access = { token: tokens.accessToken, expiresAt: tokens.accessExpiresAt };

    if (session !== current) {
      // Locked meanwhile: the token on disk is used up, so the new one has to be written all the same.
      if (state.status === 'locked' && lockedSession === current) await save(current);
      else revoke(tokens.refreshToken);
      throw closed();
    }
    // First the disk, then the use of the token: a crash in between must not lose the session.
    await save(current);
    if (session !== current) throw closed();
    enter(current);
    return tokens.accessToken;
  }

  const closed = () =>
    new AuthError(state.status === 'locked' ? 'locked' : 'signed_out', 'The session was closed');

  /** Which session `lock()` closed. Holds no token once a running refresh is done. */
  let lockedSession: Session | null = null;

  async function getAccessToken(): Promise<string> {
    const mine = current();
    const { access } = mine;
    if (access && (access.expiresAt === null || access.expiresAt - MARGIN_MS > Date.now())) {
      return access.token;
    }
    return refresh(mine);
  }

  function current(): Session {
    if (session) return session;
    if (state.status === 'locked') throw new AuthError('locked', 'Unlock first');
    throw new AuthError('signed_out', 'Not signed in');
  }

  function lock() {
    // The state changes when the keychain has the token behind the lock, `guarded` already before.
    if (!session?.guarded || state.status !== 'signedIn' || !state.biometricLock) return;
    const leaving = session;
    session = null;
    lockedSession = leaving;
    if (!leaving.refreshing) forget(leaving);
    else leaving.refreshing.catch(() => {}).finally(() => forget(leaving));
    clearTimeout(deadline);
    setState({ status: 'locked', user: leaving.user });
  }

  async function unlockNow(): Promise<boolean> {
    if (state.status !== 'locked') return state.status === 'signedIn';
    // A refresh that was running when the app was locked still has to write its token.
    await lockedSession?.refreshing?.catch(() => {});
    const { user } = state;
    let token: string | null;
    let profile: Profile | null;
    try {
      profile = readProfile(await inStore(() => store.get(PROFILE, false)));
      token = await inStore(() => store.get(TOKEN, true));
    } catch (error) {
      if (error instanceof AuthError && error.code === 'cancelled') return false;
      throw error;
    }
    // A login or logout while the prompt was open.
    if (state.status !== 'locked') return false;
    if (!token) {
      await end('biometrics_changed');
      return false;
    }
    lockedSession = null;
    session = {
      user: profile?.user ?? user,
      refreshToken: token,
      access: null,
      expiresAt: profile?.expiresAt ?? null,
      guarded: true,
      refreshing: null,
    };
    enter(session);
    return session !== null; // enter() ends a session that has run out
  }

  return {
    getState: () => state,

    subscribe(listener: () => void): () => void {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },

    /**
     * Restores the session of the last run. Needs no connection: the token is refreshed when it is used.
     * If the keychain could not be read (iOS refuses that while the phone is locked, for example when a
     * push starts the app), the state is "signedOut", and calling it again tries again.
     */
    async start(): Promise<void> {
      if (state.status !== 'starting' && !unread) return;
      const before = state;
      let failed = false;
      let profile: Profile | null = null;
      let token: string | null = null;
      try {
        profile = readProfile(await inStore(() => store.get(PROFILE, false)));
        if (profile && !profile.guarded) token = await inStore(() => store.get(TOKEN, false));
      } catch (error) {
        failed = true;
        onStoreError(error);
      }
      if (state !== before) return;
      if (profile?.expiresAt && profile.expiresAt <= Date.now()) return end('expired');
      if (profile?.guarded) return setState({ status: 'locked', user: profile.user });
      if (!profile || !token) {
        setState({ status: 'signedOut', reason: null });
        unread = failed;
        return;
      }
      session = { ...profile, refreshToken: token, access: null, refreshing: null };
      enter(session);
    },

    signIn: (credentials: { email: string; password: string }) => open('login', credentials, ++attempt),

    register: (details: { email: string; password: string; [key: string]: unknown }) =>
      open('register', details, ++attempt),

    /** Login in the browser of the system, see `google()`. */
    async signInWith(provider: OAuthProvider): Promise<User | null> {
      if (!options.openAuthSession) throw new AuthError('setup', 'openAuthSession is not configured');
      const mine = ++attempt;
      const proof = await authorize(provider, options.openAuthSession);
      return open(`oauth/${encodeURIComponent(provider.name)}`, proof, mine);
    },

    async signOut(): Promise<void> {
      // Behind a lock the token is not readable, so the server cannot be told.
      if (session) revoke(session.refreshToken);
      attempt += 1; // only here: a session that ends by itself must not cancel a login that is running
      await end('user');
    },

    /** Puts the refresh token behind the fingerprint or face, or takes it out again. */
    async setBiometricLock(on: boolean): Promise<void> {
      const mine = current();
      const before = mine.guarded;
      if (before === on) return;
      mine.guarded = on;
      const { refreshToken, user, expiresAt } = mine;
      try {
        await inStore(async () => {
          await store.set(TOKEN, refreshToken, on);
          await store.set(PROFILE, JSON.stringify({ user, expiresAt, guarded: on }), false);
        });
      } catch (error) {
        mine.guarded = before;
        await save(mine);
        throw error;
      }
      if (session === mine) enter(mine);
    },

    /** Forgets the tokens in memory; `unlock()` brings them back. Does nothing without a biometric lock. */
    lock,

    /** Asks for fingerprint or face. False if the user cancelled or the session is gone. */
    unlock(): Promise<boolean> {
      unlocking ??= unlockNow().finally(() => {
        unlocking = null;
      });
      return unlocking;
    },

    isUnlocking: () => unlocking !== null,

    /** Checks the end of the session. Timers stand still in the background, so call it on return. */
    checkExpiry() {
      if (session) watchDeadline(session.expiresAt);
    },

    /** For anything that is not `fetch`, for example a WebSocket. Refreshes if necessary. */
    getAccessToken,

    /**
     * `fetch` with the access token. If the server answers 401 the token is refreshed and
     * the request sent once more. Refuses addresses which must not see the token.
     */
    async fetch(input: string, init: RequestInit = {}): Promise<Response> {
      const url = input.startsWith('/') ? baseUrl + input : input;
      if (!trusted.has(originOf(url))) {
        throw new AuthError('setup', `Not sending the access token to ${url}`);
      }
      const mine = current();
      const attemptWith = (token: string) => {
        const headers = new Headers(init.headers);
        headers.set('authorization', `Bearer ${token}`);
        return (options.fetch ?? fetch)(url, { ...init, headers });
      };

      const token = await getAccessToken();
      const response = await attemptWith(token);
      if (response.status !== 401 || session !== mine) return response;
      // Another request may have refreshed while this one was on its way.
      const newer = mine.access && mine.access.token !== token;
      return attemptWith(newer ? await getAccessToken() : await refresh(mine));
    },
  };
}

export type Auth = ReturnType<typeof createAuth>;

function forget(session: Session) {
  session.refreshToken = '';
  session.access = null;
}

function readProfile(text: string | null): Profile | null {
  try {
    const profile = JSON.parse(text ?? 'null');
    return typeof profile?.guarded === 'boolean' ? profile : null;
  } catch {
    return null;
  }
}

/**
 * Scheme, host and port, or null for anything unusual. A prefix check would accept
 * `https://api.example.com.evil.net` and `https://api.example.com@evil.net`.
 */
function originOf(url: string): string | null {
  const match = /^(https?):\/\/([^/?#\\@\s]+)(?=[/?#]|$)/i.exec(url);
  if (!match) return null;
  const scheme = match[1]!.toLowerCase();
  return `${scheme}://${match[2]!.toLowerCase().replace(scheme === 'https' ? /:443$/ : /:80$/, '')}`;
}
