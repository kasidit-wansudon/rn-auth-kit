export type AuthErrorCode =
  | 'invalid_credentials'
  /** No session, or it ended while the call was running. */
  | 'signed_out'
  /** There is a session, but it waits for `unlock()`. */
  | 'locked'
  /** No answer from the server. The session stays. */
  | 'network'
  /** The server answered with something else than tokens. The session stays. */
  | 'server'
  /** The user closed the browser or the fingerprint prompt. */
  | 'cancelled'
  /** The answer of the login page does not belong to this login. */
  | 'oauth'
  | 'setup';

export class AuthError extends Error {
  readonly name = 'AuthError';

  constructor(
    readonly code: AuthErrorCode,
    message: string,
    /** HTTP status, if there was an answer. */
    readonly status?: number,
  ) {
    super(message);
  }
}

export type User = { id: string; email?: string; [key: string]: unknown };

export type TokenSet = {
  accessToken: string;
  refreshToken: string;
  /** Device time at which the access token runs out; null if the server does not say. */
  accessExpiresAt: number | null;
  /** Device time at which the whole session is over; null if the server does not say. */
  sessionExpiresAt: number | null;
  user: User | null;
};

/** Claims of a JWT. The signature is not checked: only the server can trust what is in here. */
export function decodeJwt(token: string): Record<string, unknown> | null {
  try {
    const payload = token.split('.')[1]!.replace(/-/g, '+').replace(/_/g, '/');
    const bytes = atob(payload + '='.repeat((4 - (payload.length % 4)) % 4));
    // atob gives one character per byte; this turns the bytes back into UTF-8 text.
    const text = decodeURIComponent(
      Array.from(bytes, (c) => `%${c.charCodeAt(0).toString(16).padStart(2, '0')}`).join(''),
    );
    const claims = JSON.parse(text);
    return typeof claims === 'object' && !Array.isArray(claims) ? claims : null;
  } catch {
    return null;
  }
}

/**
 * Reads the answer of login, register, refresh and oauth. Null if it is something else.
 * A server that does not rotate leaves the refresh token out; then `oldRefreshToken` stays.
 */
export function readTokens(body: any, now: number, oldRefreshToken?: string): TokenSet | null {
  const refreshToken = body?.refresh_token ?? oldRefreshToken;
  if (typeof body?.access_token !== 'string' || typeof refreshToken !== 'string') return null;

  let lifetime = body.expires_in;
  if (typeof lifetime !== 'number') {
    // `exp` alone is server time. exp - iat is a duration and right even if the phone's clock is not.
    const claims = decodeJwt(body.access_token);
    lifetime = typeof claims?.exp === 'number' && typeof claims.iat === 'number' ? claims.exp - claims.iat : null;
  }
  const session = body.refresh_expires_in;
  return {
    accessToken: body.access_token,
    refreshToken,
    accessExpiresAt: lifetime === null ? null : now + lifetime * 1000,
    sessionExpiresAt: typeof session === 'number' ? now + session * 1000 : null,
    user: readUser(body.user),
  };
}

/** Many backends number their users; the app should not have to know. */
function readUser(user: any): User | null {
  const id = user?.id;
  return typeof id === 'string' || typeof id === 'number' ? { ...user, id: String(id) } : null;
}
