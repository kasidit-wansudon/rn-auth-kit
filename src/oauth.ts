import { sha256 } from '@noble/hashes/sha2.js';
import { utf8ToBytes } from '@noble/hashes/utils.js';
import { AuthError } from './tokens';

export type OAuthProvider = {
  /** Last part of the backend path: `/auth/oauth/<name>`. */
  name: string;
  authorizeUrl: string;
  clientId: string;
  redirectUri: string;
  scope: string;
  /** Extra query parameters, for example `{ prompt: 'select_account' }`. */
  params?: Record<string, string>;
};

/**
 * Opens the system's login browser and resolves when it returns to `redirectUri`.
 * `openAuthSessionAsync` of expo-web-browser and `InAppBrowser.openAuth` have this shape.
 */
export type OpenAuthSession = (
  url: string,
  redirectUri: string,
) => Promise<{ type: string; url?: string }>;

export function google(options: { clientId: string; redirectUri: string }): OAuthProvider {
  return {
    name: 'google',
    authorizeUrl: 'https://accounts.google.com/o/oauth2/v2/auth',
    scope: 'openid email profile',
    ...options,
  };
}

export type OAuthResult = { code: string; code_verifier: string; redirect_uri: string; nonce: string };

/**
 * Authorization code flow with PKCE (RFC 7636, RFC 8252). The app never sees a client secret:
 * the backend exchanges the code, and only together with the verifier that never left this function.
 */
export async function authorize(provider: OAuthProvider, open: OpenAuthSession): Promise<OAuthResult> {
  const state = randomToken();
  const nonce = randomToken();
  const verifier = randomToken();
  const { redirectUri } = provider;
  const query = {
    ...provider.params,
    response_type: 'code',
    client_id: provider.clientId,
    redirect_uri: redirectUri,
    scope: provider.scope,
    state,
    nonce,
    code_challenge: base64url(sha256(utf8ToBytes(verifier))),
    code_challenge_method: 'S256',
  };
  const search = Object.entries(query).map(([key, value]) => `${key}=${encodeURIComponent(value)}`);
  const result = await open(`${provider.authorizeUrl}?${search.join('&')}`, redirectUri);

  if (result.type !== 'success' || !result.url) throw new AuthError('cancelled', 'Login was cancelled');
  const answer = readCallback(result.url, redirectUri);
  // First the state: without it nothing else in this URL is worth believing, not even its error.
  if (answer.get('state') !== state) throw new AuthError('oauth', 'The answer belongs to another login');
  const error = answer.get('error');
  if (error === 'access_denied') throw new AuthError('cancelled', 'Login was refused');
  if (error) throw new AuthError('oauth', `The provider answered "${error}"`);
  const code = answer.get('code');
  if (!code) throw new AuthError('oauth', 'The answer has no code');
  return { code, code_verifier: verifier, redirect_uri: redirectUri, nonce };
}

/** By hand, because custom schemes like `com.example:/callback` are not reliable in React Native's URL. */
function readCallback(url: string, redirectUri: string): Map<string, string> {
  const rest = url.slice(redirectUri.length);
  if (!url.startsWith(redirectUri) || (rest !== '' && !/^[?#]/.test(rest))) {
    throw new AuthError('oauth', 'The answer went to another address');
  }
  const query = rest.split('#')[0]!.slice(1);
  const params = new Map<string, string>();
  for (const pair of query.split('&').filter(Boolean)) {
    const [key = '', value = ''] = pair.split(/=(.*)/s);
    if (params.has(key)) throw new AuthError('oauth', `"${key}" appears twice in the answer`);
    try {
      params.set(key, decodeURIComponent(value.replace(/\+/g, ' ')));
    } catch {
      throw new AuthError('oauth', 'The answer cannot be decoded');
    }
  }
  return params;
}

function randomToken(): string {
  if (typeof globalThis.crypto?.getRandomValues !== 'function') {
    // Math.random() would work and be guessable, so rather fail.
    throw new AuthError(
      'setup',
      'crypto.getRandomValues is missing: import "react-native-get-random-values" first in index.js',
    );
  }
  return base64url(globalThis.crypto.getRandomValues(new Uint8Array(32)));
}

function base64url(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
