/** Login, lock screen and account page. A sketch to copy from, covered by test/app.test.tsx. */
import { useState } from 'react';
import { Button, Switch, Text, TextInput, View } from 'react-native';
import { AuthError, google, useAuthLifecycle, useAuthState, type Auth } from '../src';

const provider = google({
  clientId: 'YOUR_CLIENT_ID.apps.googleusercontent.com',
  redirectUri: 'com.googleusercontent.apps.YOUR_CLIENT_ID:/oauth',
});

const messages: Partial<Record<AuthError['code'], string>> = {
  invalid_credentials: 'E-mail or password is wrong',
  network: 'No connection',
  cancelled: '',
};

export function App({ auth }: { auth: Auth }) {
  useAuthLifecycle(auth, { lockAfterMs: 60_000 });
  const state = useAuthState(auth);

  switch (state.status) {
    case 'starting':
      return null;
    case 'signedOut':
      return <Login auth={auth} notice={state.reason === 'expired' ? 'Please sign in again' : ''} />;
    case 'locked':
      return (
        <View>
          <Text>Welcome back, {state.user?.email}</Text>
          <Button title="Unlock" onPress={() => auth.unlock().catch((error) => console.warn(error))} />
          <Button title="Use another account" onPress={() => auth.signOut()} />
        </View>
      );
    case 'signedIn':
      return (
        <View>
          <Text>{state.user?.email}</Text>
          <Switch
            accessibilityLabel="Biometric lock"
            value={state.biometricLock}
            onValueChange={(on) => auth.setBiometricLock(on).catch((error) => console.warn(error))}
          />
          <Button title="Sign out" onPress={() => auth.signOut()} />
        </View>
      );
  }
}

function Login({ auth, notice }: { auth: Auth; notice: string }) {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [message, setMessage] = useState(notice);
  const [busy, setBusy] = useState(false);

  const attempt = async (login: () => Promise<unknown>) => {
    setBusy(true);
    setMessage('');
    try {
      await login();
    } catch (error) {
      setBusy(false);
      const known = error instanceof AuthError ? messages[error.code] : undefined;
      setMessage(known ?? 'Something went wrong');
    }
  };

  return (
    <View>
      <TextInput
        accessibilityLabel="E-mail"
        autoCapitalize="none"
        autoComplete="email"
        keyboardType="email-address"
        value={email}
        onChangeText={setEmail}
      />
      <TextInput
        accessibilityLabel="Password"
        autoComplete="current-password"
        secureTextEntry
        value={password}
        onChangeText={setPassword}
      />
      <Button title="Sign in" disabled={busy} onPress={() => attempt(() => auth.signIn({ email, password }))} />
      <Button title="Continue with Google" disabled={busy} onPress={() => attempt(() => auth.signInWith(provider))} />
      <Text accessibilityRole="alert">{message}</Text>
    </View>
  );
}
