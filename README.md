# rn-auth-kit

The session of a React Native app: who is signed in, with which token, and when is it over.

Logging in is the easy part. This kit is about what comes after: five requests that notice the dead
access token at the same moment, an answer that arrives after the logout, a phone without signal, a
session that ends while the app is in the background.

- **Refresh token rotation** with one refresh for all waiting requests; the new token is stored
  before it is used
- **Biometric lock**: the refresh token itself sits behind Face ID, Touch ID or fingerprint, so there
  is no "unlocked" flag that could be flipped
- **Login in the system browser** with OAuth authorization code and PKCE; Google is preconfigured
- **Logs out only for a reason**: refused token, end of the session, changed Face ID or fingerprints
  on iOS. Not for a bad connection, a 503 or a hotel login page

## See it work

```bash
git clone https://github.com/kasidit-wansudon/rn-auth-kit.git
cd rn-auth-kit
npm install
npm run example
```

```
- first start: signedOut
- Google login with PKCE: signedIn as anna@example.com
- 5 requests with a dead access token: 200,200,200,200,200, refreshes: 1
- restart with biometric lock: locked
- prompt cancelled: unlocked false, still locked
- finger accepted: unlocked true, GET /me 200
- session ended on the server: signed_out
- state: {"status":"signedOut","reason":"expired"}, secrets left on the phone: 0
```

This runs the real session code in Node, against the backend in [`dev/`](dev) and a keychain made of a
`Map`. The screens for it are in [`example/App.tsx`](example/App.tsx).

## Use it

Not on npm. The package is TypeScript source and is compiled by Metro together with your app.

```bash
npm install github:kasidit-wansudon/rn-auth-kit react-native-keychain
```

For Face ID, iOS wants a reason in `Info.plist` under `NSFaceIDUsageDescription`.

```ts
import { createAuth, keychainStore } from 'rn-auth-kit';

export const auth = createAuth({
  baseUrl: 'https://api.example.com/v1',
  store: keychainStore({ prompt: { title: 'Unlock Example' } }),
});
```

```tsx
import { useAuthLifecycle, useAuthState } from 'rn-auth-kit';

function Root() {
  useAuthLifecycle(auth, { lockAfterMs: 60_000 }); // starts the session, locks after a minute away
  const state = useAuthState(auth);

  if (state.status === 'starting') return <Splash />;
  if (state.status === 'signedOut') return <Login expired={state.reason === 'expired'} />;
  if (state.status === 'locked') return <Unlock name={state.user?.email} onPress={() => auth.unlock().catch(showError)} />;
  return <Home />;
}
```

| Call | |
|---|---|
| `signIn({ email, password })`, `register({ … })` | Rejects with an `AuthError`; `error.code` is for your code, `message` for the log |
| `signInWith(google({ clientId, redirectUri }))` | Needs `openAuthSession`, see below |
| `fetch('/orders', init)` | `fetch` with the access token; after a 401 it refreshes and tries once more |
| `getAccessToken()` | A valid token for a WebSocket and the like |
| `setBiometricLock(true)`, `lock()`, `unlock()` | |
| `signOut()` | Works offline; tells the server if it can |

`fetch` refuses every address outside `baseUrl` and `trustedOrigins`, so the token cannot end up in an
image CDN or behind a link from a server answer.

### Login with Google

```ts
import * as WebBrowser from 'expo-web-browser'; // or InAppBrowser.openAuth
createAuth({ …, openAuthSession: WebBrowser.openAuthSessionAsync });
```

React Native has no `crypto.getRandomValues`; import
[react-native-get-random-values](https://github.com/LinusU/react-native-get-random-values) at the top of
`index.js`. Without it the login stops with an error instead of using guessable numbers. Other providers
work if they support PKCE for native apps: pass an object with `name`, `authorizeUrl`, `clientId`,
`redirectUri` and `scope`.

## What the backend has to do

All routes are `POST` with JSON below `<baseUrl>/auth`. The first four answer with tokens.

| Route | Body |
|---|---|
| `/register`, `/login` | `email`, `password` |
| `/refresh` | `refresh_token` |
| `/oauth/<name>` | `code`, `code_verifier`, `redirect_uri`, `nonce`. Exchange the code at the provider and compare the nonce in the ID token |
| `/logout` | `refresh_token`: end that session |

```json
{
  "access_token": "…", "refresh_token": "…",
  "expires_in": 900, "refresh_expires_in": 2592000,
  "user": { "id": "42", "email": "anna@example.com" }
}
```

`expires_in`, `refresh_expires_in` and `user` are optional. A 400 or 401 from `/refresh` means "this
session is over"; any other failure leaves the user signed in.

If you rotate refresh tokens, accept the previous one for a few seconds longer. A phone that loses the
connection right after the refresh asks again with the old token, and that is not a thief.
`dev/backend.ts` shows it.

## Limits

- Tested in Node and with React Native's Jest preset. Keychain, fingerprint and Google's login page are
  replaced by fakes in the tests; the kit has not run on a phone yet.
- On Android a guarded refresh token may have at most 245 characters, because only the RSA storage of
  react-native-keychain can be written without a prompt. Opaque tokens fit, most JWTs do not.
- On Android a newly added fingerprint can open the lock too; react-native-keychain ties the key to the
  set of fingers only on iOS.
- On Android the key stays open for five seconds after any unlock of the phone, a fixed value of
  react-native-keychain. Somebody who opens your app right after the PIN screen may not be asked again.
- The iOS keychain cannot be read while the phone is locked. If a push starts the app then, the state is
  `signedOut` until the app comes to the front, where `useAuthLifecycle` reads it again.
- The iOS keychain survives deleting the app. After a reinstall the old session is still there.
- `signOut()` while offline or locked cannot revoke the token on the server.
- `fetch` checks the address you give it, not where a redirect of that server leads.
- No Apple or Facebook login: both need their own native SDK.

## Tests

`npm test` and `npm run typecheck`. Most tests are about order: logout during a refresh, lock during a
refresh, a slow keychain, the 401 of the previous user.

[MIT](LICENSE)
