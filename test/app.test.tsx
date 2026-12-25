import { act, render, screen, userEvent, waitFor } from '@testing-library/react-native';
import { AppState } from 'react-native';
import { App } from '../example/App';
import { anna, phone } from './setup';

jest.mock('react-native-keychain', () => ({}));

let appState: (state: string) => void = () => {};
beforeEach(() => {
  jest.spyOn(AppState, 'addEventListener').mockImplementation((_, listener) => {
    appState = listener as typeof appState;
    return { remove() {} } as never;
  });
});
afterEach(() => jest.restoreAllMocks());

/** The app leaves the screen and comes back `ms` later. */
async function away(ms: number) {
  const now = Date.now();
  const clock = jest.spyOn(Date, 'now').mockReturnValue(now);
  await act(async () => appState('background'));
  clock.mockReturnValue(now + ms);
  await act(async () => appState('active'));
  clock.mockRestore();
}

test('wrong password, right password, sign out', async () => {
  const { auth } = await phone();
  await auth.signOut();
  await render(<App auth={auth} />);
  const user = userEvent.setup();
  await user.paste(screen.getByLabelText('E-mail'), anna.email);
  await user.paste(screen.getByLabelText('Password'), 'wrong');
  await user.press(screen.getByRole('button', { name: 'Sign in' }));
  await screen.findByText('E-mail or password is wrong');

  await user.paste(screen.getByLabelText('Password'), anna.password);
  await user.press(screen.getByRole('button', { name: 'Sign in' }));
  await user.press(await screen.findByRole('button', { name: 'Sign out' }));
  await screen.findByLabelText('Password');
});

test('locks after a minute in the background, not before', async () => {
  const { auth } = await phone();
  await auth.setBiometricLock(true);
  await render(<App auth={auth} />);
  await away(59_000);
  screen.getByText(anna.email);
  await away(60_000);
  screen.getByText(`Welcome back, ${anna.email}`);
  await act(async () => void (await auth.unlock()));
  await away(-5000); // the clock was turned back
  screen.getByText(`Welcome back, ${anna.email}`);
  await userEvent.press(screen.getByRole('button', { name: 'Unlock' }));
  await screen.findByRole('button', { name: 'Sign out' });
});

test('the PIN screen of Android, which sends the app to the background, does not lock it again', async () => {
  const { auth, device } = await phone();
  await auth.setBiometricLock(true);
  await render(<App auth={auth} />);
  await away(60_000);
  await act(async () => {
    const unlocking = auth.unlock();
    appState('background');
    await unlocking;
  });
  jest.spyOn(Date, 'now').mockReturnValue(Date.now() + 120_000);
  await act(async () => appState('active'));
  expect(auth.getState().status).toBe('signedIn');
  expect(device.prompts).toBe(1);
});

test('notices on return that the session ran out while timers stood still', async () => {
  const { auth } = await phone();
  await render(<App auth={auth} />);
  await away(31 * 86_400_000);
  await waitFor(() => screen.getByText('Please sign in again'));
});

test('coming to the front reads the keychain again if that failed while the phone was locked', async () => {
  const { store, launch } = await phone();
  let phoneLocked = true;
  const auth = await launch({
    store: { ...store, get: (...args) => (phoneLocked ? Promise.reject(new Error('locked')) : store.get(...args)) },
  });
  await render(<App auth={auth} />);
  screen.getByLabelText('Password');
  phoneLocked = false;
  await act(async () => appState('active'));
  await screen.findByText(anna.email);
});
