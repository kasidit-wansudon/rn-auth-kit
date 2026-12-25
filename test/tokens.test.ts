import { decodeJwt, readTokens } from '../src/tokens';

const jwt = (claims: object) => `h.${Buffer.from(JSON.stringify(claims)).toString('base64url')}.s`;

test('decodes claims with any alphabet and any length of padding', () => {
  for (const name of ['a', 'ab', 'abc', 'สมชาย', '🙂?>~']) expect(decodeJwt(jwt({ name }))).toEqual({ name });
});

test.each(['', 'a.b', 'a.%%%.c', `h.${btoa('[1]')}.s`, `h.${btoa('null')}.s`])('null for %j', (token) => {
  expect(decodeJwt(token)).toBeNull();
});

test('takes the lifetime from the token, so that a wrong clock on the phone does not matter', () => {
  // The phone thinks it is 1970.
  const body = { access_token: jwt({ iat: 1_700_000_000, exp: 1_700_000_600 }), refresh_token: 'r' };
  expect(readTokens(body, 5000)!.accessExpiresAt).toBe(605_000);
  expect(readTokens({ ...body, expires_in: 60 }, 5000)!.accessExpiresAt).toBe(65_000);
  expect(readTokens({ access_token: 'opaque', refresh_token: 'r' }, 5000)!.accessExpiresAt).toBeNull();
});

test('a numeric user id arrives as text, a user without id does not arrive', () => {
  const body = { access_token: 'a', refresh_token: 'r' };
  expect(readTokens({ ...body, user: { id: 42, name: 'Anna' } }, 0)!.user).toEqual({ id: '42', name: 'Anna' });
  expect(readTokens({ ...body, user: { name: 'Anna' } }, 0)!.user).toBeNull();
});
