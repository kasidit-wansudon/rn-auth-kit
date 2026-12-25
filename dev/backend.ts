import { createHash, createHmac, randomBytes, randomUUID, scryptSync, timingSafeEqual } from 'node:crypto';

/**
 * The server side of the kit, in memory, for the tests and the example. It behaves like a real one
 * where it matters: refresh tokens rotate, and a token that is used twice ends the session, because
 * one of the two users must be a thief. Do not put it on the internet.
 */
export class DevBackend {
  accessSeconds = 300;
  sessionSeconds = 30 * 86_400;
  /** A client that lost the answer to a refresh asks again with the old token. This long that is fine. */
  leewayMs = 10_000;
  readonly log: string[] = [];

  #secret = randomBytes(32);
  #users = new Map<string, { id: string; email: string; salt: Buffer; hash: Buffer | null }>();
  #refresh = new Map<string, { family: string; userId: string; usedAt: number | null }>();
  #families = new Map<string, number>();
  #codes = new Map<string, { challenge: string; redirectUri: string; nonce: string; email: string }>();
  #epoch = 0;

  /** Has the signature of `fetch`, so that the kit can talk to it without a socket. */
  readonly fetch = async (input: unknown, init: RequestInit = {}): Promise<Response> => {
    const { pathname } = new URL(String(input));
    const route = `${init.method ?? 'GET'} ${pathname}`;
    const body = typeof init.body === 'string' ? JSON.parse(init.body) : {};
    this.log.push(route);
    switch (route) {
      case 'POST /auth/register':
        return this.#register(body);
      case 'POST /auth/login':
        return this.#login(body);
      case 'POST /auth/refresh':
        return this.#rotate(String(body.refresh_token));
      case 'POST /auth/logout': {
        const known = this.#refresh.get(String(body.refresh_token));
        if (known) this.#families.delete(known.family);
        return new Response(null, { status: 204 });
      }
      case 'POST /auth/oauth/google':
        return this.#exchange(body);
    }
    const user = this.#authenticate(new Headers(init.headers).get('authorization'));
    if (!user) return reply(401, { error: 'invalid_token' });
    if (route === 'GET /me') return reply(200, user);
    if (route === 'POST /echo') return reply(200, body);
    return reply(404, { error: 'not_found' });
  };

  /** What a phone does in the login browser. Returns the address the browser is sent back to. */
  approveInBrowser(authorizeUrl: string, email: string): string {
    const query = new URL(authorizeUrl).searchParams;
    const code = randomBytes(16).toString('hex');
    this.#codes.set(code, {
      challenge: query.get('code_challenge')!,
      redirectUri: query.get('redirect_uri')!,
      nonce: query.get('nonce')!,
      email,
    });
    return `${query.get('redirect_uri')}?code=${code}&state=${query.get('state')}`;
  }

  /** From now on every access token given out so far is refused. */
  expireAccessTokens() {
    this.#epoch += 1;
  }

  endAllSessions() {
    this.#families.clear();
  }

  liveSessions = () => this.#families.size;

  #register({ email, password }: { email: string; password: string }) {
    if (this.#users.has(email)) return reply(400, { error: 'email_taken' });
    const salt = randomBytes(16);
    const user = { id: randomUUID(), email, salt, hash: scryptSync(password, salt, 32) };
    this.#users.set(email, user);
    return this.#tokens(user, randomUUID());
  }

  #login({ email, password }: { email: string; password: string }) {
    const user = this.#users.get(email);
    const right = user?.hash && timingSafeEqual(user.hash, scryptSync(String(password), user.salt, 32));
    return right ? this.#tokens(user, randomUUID()) : reply(401, { error: 'wrong_email_or_password' });
  }

  #exchange(body: Record<string, string>) {
    const grant = this.#codes.get(body.code!);
    this.#codes.delete(body.code!);
    const challenge = createHash('sha256').update(String(body.code_verifier)).digest('base64url');
    // A real backend sends code and verifier to the provider and compares the nonce in the ID token.
    if (!grant || grant.challenge !== challenge || grant.redirectUri !== body.redirect_uri || grant.nonce !== body.nonce) {
      return reply(400, { error: 'invalid_grant' });
    }
    let user = this.#users.get(grant.email);
    if (!user) {
      user = { id: randomUUID(), email: grant.email, salt: randomBytes(16), hash: null };
      this.#users.set(grant.email, user);
    }
    return this.#tokens(user, randomUUID());
  }

  #rotate(token: string) {
    const known = this.#refresh.get(token);
    if (!known || (this.#families.get(known.family) ?? 0) <= Date.now()) {
      return reply(401, { error: 'invalid_grant' });
    }
    if (known.usedAt !== null && Date.now() - known.usedAt > this.leewayMs) {
      this.#families.delete(known.family);
      return reply(401, { error: 'token_reused' });
    }
    known.usedAt ??= Date.now();
    const user = [...this.#users.values()].find(({ id }) => id === known.userId)!;
    return this.#tokens(user, known.family);
  }

  #tokens(user: { id: string; email: string }, family: string) {
    if (!this.#families.has(family)) {
      this.#families.set(family, Date.now() + this.sessionSeconds * 1000);
    }
    const refreshToken = randomBytes(32).toString('base64url');
    this.#refresh.set(refreshToken, { family, userId: user.id, usedAt: null });
    const iat = Math.floor(Date.now() / 1000);
    return reply(200, {
      access_token: this.#sign({ sub: user.id, email: user.email, epoch: this.#epoch, iat, exp: iat + this.accessSeconds }),
      refresh_token: refreshToken,
      expires_in: this.accessSeconds,
      refresh_expires_in: Math.round((this.#families.get(family)! - Date.now()) / 1000),
      user: { id: user.id, email: user.email },
    });
  }

  #sign(claims: object): string {
    const part = (value: object) => Buffer.from(JSON.stringify(value)).toString('base64url');
    const text = `${part({ alg: 'HS256', typ: 'JWT' })}.${part(claims)}`;
    return `${text}.${createHmac('sha256', this.#secret).update(text).digest('base64url')}`;
  }

  #authenticate(header: string | null) {
    const [head, payload, signature] = (header ?? '').replace(/^Bearer /, '').split('.');
    const expected = createHmac('sha256', this.#secret).update(`${head}.${payload}`).digest('base64url');
    if (!payload || signature !== expected) return null;
    const claims = JSON.parse(Buffer.from(payload, 'base64url').toString());
    if (claims.exp <= Date.now() / 1000 || claims.epoch !== this.#epoch) return null;
    return { id: claims.sub, email: claims.email };
  }
}

const reply = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
