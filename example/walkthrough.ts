/** One session from login to logout against the development backend: `npm run example`. */
import { DevBackend } from '../dev/backend';
import { memoryStore } from '../dev/memory-store';
import { createAuth } from '../src/auth';
import { google } from '../src/oauth';

async function main() {
  const backend = new DevBackend();
  const { store, phone } = memoryStore();
  const newApp = () =>
    createAuth({
      baseUrl: 'https://api.example.com',
      store,
      fetch: backend.fetch,
      openAuthSession: async (url) => ({
        type: 'success',
        url: backend.approveInBrowser(url, 'anna@example.com'),
      }),
    });
  const count = (path: string) => backend.log.filter((line) => line.endsWith(path)).length;
  const say = (text: string) => console.log(`- ${text}`);

  let auth = newApp();
  await auth.start();
  say(`first start: ${auth.getState().status}`);

  const user = await auth.signInWith(
    google({ clientId: 'demo', redirectUri: 'com.example.app:/oauth' }),
  );
  say(`Google login with PKCE: ${auth.getState().status} as ${user?.email}`);

  backend.expireAccessTokens();
  const answers = await Promise.all(Array.from({ length: 5 }, () => auth.fetch('/me')));
  say(`5 requests with a dead access token: ${answers.map((a) => a.status)}, refreshes: ${count('/refresh')}`);

  await auth.setBiometricLock(true);
  auth = newApp(); // the app was killed and opened again
  await auth.start();
  say(`restart with biometric lock: ${auth.getState().status}`);
  phone.finger = 'cancel';
  say(`prompt cancelled: unlocked ${await auth.unlock()}, still ${auth.getState().status}`);
  phone.finger = 'right';
  say(`finger accepted: unlocked ${await auth.unlock()}, GET /me ${(await auth.fetch('/me')).status}`);

  backend.endAllSessions(); // for example "log out all devices" on the website
  backend.expireAccessTokens();
  await auth.fetch('/me').catch((error) => say(`session ended on the server: ${error.code}`));
  say(`state: ${JSON.stringify(auth.getState())}, secrets left on the phone: ${phone.entries.size}`);
}

// The "killed" app of the first half still has a timer for the end of its session.
main().then(() => process.exit());
