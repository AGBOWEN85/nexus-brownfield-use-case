import { afterEach, beforeEach, describe, expect, it, jest } from '@jest/globals';
import * as jwt from 'jsonwebtoken';

/**
 * Tests exercise the real auth.ts / token.utils.ts modules (no mocked logic):
 * the module must refuse to load without JWT_SECRET, and the middleware must
 * reject tokens forged with the former hard-coded fallback key.
 */

const LEGACY_FALLBACK = 'superSecret';
const TEST_SECRET = 'unit-test-secret-which-is-long-enough-0123456789';

type Middleware = (req: unknown, res: unknown, next: (err?: unknown) => void) => void;
type AuthModule = { required: Middleware; optional: Middleware };
type AuthedRequest = { headers: Record<string, string>; auth?: { user?: { id?: number } } };
type Outcome = { err?: { code?: string; name?: string }; req: AuthedRequest };

// Load the module fresh each time so module-level evaluation is re-run
// against the current process.env.
const loadAuth = (): AuthModule => {
  let mod: { default: AuthModule } | undefined;
  jest.isolateModules(() => {
    // eslint-disable-next-line @typescript-eslint/no-var-requires
    mod = require('../../app/routes/auth/auth');
  });
  return (mod as { default: AuthModule }).default;
};

const loadGenerateToken = (): ((id: number) => string) => {
  let fn: ((id: number) => string) | undefined;
  jest.isolateModules(() => {
    // eslint-disable-next-line @typescript-eslint/no-var-requires
    fn = require('../../app/routes/auth/token.utils').default;
  });
  return fn as (id: number) => string;
};

const run = (middleware: Middleware, authorization?: string): Promise<Outcome> =>
  new Promise((resolve) => {
    const req: AuthedRequest = { headers: authorization ? { authorization } : {} };
    middleware(req, {}, (err?: unknown) => resolve({ err: err as Outcome['err'], req }));
  });

const b64url = (value: object): string => Buffer.from(JSON.stringify(value)).toString('base64url');

describe('auth module (real implementation)', () => {
  const originalSecret = process.env.JWT_SECRET;

  beforeEach(() => {
    process.env.JWT_SECRET = TEST_SECRET;
  });

  afterEach(() => {
    if (originalSecret === undefined) {
      delete process.env.JWT_SECRET;
    } else {
      process.env.JWT_SECRET = originalSecret;
    }
  });

  describe('module load (fail closed)', () => {
    it.each([
      ['unset', undefined],
      ['empty', ''],
      ['spaces', '   '],
      ['tabs/newlines', '\t\r\n'],
    ])('refuses to load auth.ts when JWT_SECRET is %s', (_label, value) => {
      if (value === undefined) {
        delete process.env.JWT_SECRET;
      } else {
        process.env.JWT_SECRET = value;
      }
      expect(() => loadAuth()).toThrow(/JWT_SECRET/);
    });

    it('loads and exposes required and optional middleware when JWT_SECRET is set', () => {
      const auth = loadAuth();
      expect(typeof auth.required).toBe('function');
      expect(typeof auth.optional).toBe('function');
    });
  });

  describe('required middleware', () => {
    it('accepts a token signed with the configured secret (Token scheme)', async () => {
      const token = jwt.sign({ user: { id: 7 } }, TEST_SECRET, { algorithm: 'HS256' });
      const { err, req } = await run(loadAuth().required, `Token ${token}`);
      expect(err).toBeUndefined();
      expect(req.auth?.user?.id).toBe(7);
    });

    it('accepts a token signed with the configured secret (Bearer scheme)', async () => {
      const token = jwt.sign({ user: { id: 8 } }, TEST_SECRET, { algorithm: 'HS256' });
      const { err, req } = await run(loadAuth().required, `Bearer ${token}`);
      expect(err).toBeUndefined();
      expect(req.auth?.user?.id).toBe(8);
    });

    it('rejects a request without credentials', async () => {
      const { err, req } = await run(loadAuth().required);
      expect(err?.code).toBe('credentials_required');
      expect(req.auth).toBeUndefined();
    });

    it('rejects an unsupported authorization scheme', async () => {
      const token = jwt.sign({ user: { id: 1 } }, TEST_SECRET);
      const { err } = await run(loadAuth().required, `Basic ${token}`);
      expect(err?.code).toBe('credentials_required');
    });

    it('rejects a token forged with the legacy "superSecret" fallback', async () => {
      const forged = jwt.sign({ user: { id: 1 } }, LEGACY_FALLBACK, { algorithm: 'HS256' });
      const { err, req } = await run(loadAuth().required, `Token ${forged}`);
      expect(err?.name).toBe('UnauthorizedError');
      expect(err?.code).toBe('invalid_token');
      expect(req.auth).toBeUndefined();
    });

    it('rejects a token signed with an unrelated secret', async () => {
      const forged = jwt.sign({ user: { id: 1 } }, 'some-other-secret');
      const { err } = await run(loadAuth().required, `Token ${forged}`);
      expect(err?.code).toBe('invalid_token');
    });

    it('rejects an unsigned (alg=none) token', async () => {
      const unsigned = `${b64url({ alg: 'none', typ: 'JWT' })}.${b64url({ user: { id: 1 } })}.`;
      const { err, req } = await run(loadAuth().required, `Token ${unsigned}`);
      expect(err?.code).toBe('invalid_token');
      expect(req.auth).toBeUndefined();
    });

    it('rejects a token using a non-HS256 algorithm even with the right secret', async () => {
      const hs512 = jwt.sign({ user: { id: 1 } }, TEST_SECRET, { algorithm: 'HS512' });
      const { err } = await run(loadAuth().required, `Token ${hs512}`);
      expect(err?.code).toBe('invalid_token');
    });

    it('rejects an expired token', async () => {
      const expired = jwt.sign({ user: { id: 1 } }, TEST_SECRET, { expiresIn: -10 });
      const { err } = await run(loadAuth().required, `Token ${expired}`);
      expect(err?.code).toBe('invalid_token');
    });

    it('rejects a tampered payload', async () => {
      const [header, , signature] = jwt.sign({ user: { id: 1 } }, TEST_SECRET).split('.');
      const tampered = `${header}.${b64url({ user: { id: 2 } })}.${signature}`;
      const { err } = await run(loadAuth().required, `Token ${tampered}`);
      expect(err?.code).toBe('invalid_token');
    });

    it('rejects a malformed token', async () => {
      const { err } = await run(loadAuth().required, 'Token not-a-jwt');
      expect(err?.code).toBe('invalid_token');
    });
  });

  describe('optional middleware', () => {
    it('lets anonymous requests through without setting req.auth', async () => {
      const { err, req } = await run(loadAuth().optional);
      expect(err).toBeUndefined();
      expect(req.auth).toBeUndefined();
    });

    it('populates req.auth for a valid token', async () => {
      const token = jwt.sign({ user: { id: 42 } }, TEST_SECRET);
      const { err, req } = await run(loadAuth().optional, `Token ${token}`);
      expect(err).toBeUndefined();
      expect(req.auth?.user?.id).toBe(42);
    });

    it('rejects a token forged with the legacy "superSecret" fallback', async () => {
      const forged = jwt.sign({ user: { id: 1 } }, LEGACY_FALLBACK);
      const { err, req } = await run(loadAuth().optional, `Token ${forged}`);
      expect(err?.code).toBe('invalid_token');
      expect(req.auth).toBeUndefined();
    });
  });

  describe('secret captured at load time', () => {
    it('keeps verifying with the secret present at load, not a later env value', async () => {
      const auth = loadAuth();
      process.env.JWT_SECRET = 'changed-after-load';
      const original = jwt.sign({ user: { id: 3 } }, TEST_SECRET);
      const { err } = await run(auth.required, `Token ${original}`);
      expect(err).toBeUndefined();
    });
  });

  describe('generateToken (token.utils)', () => {
    it.each([
      ['unset', undefined],
      ['empty', ''],
      ['whitespace', '  \t '],
    ])('throws instead of signing when JWT_SECRET is %s', (_label, value) => {
      const generateToken = loadGenerateToken();
      if (value === undefined) {
        delete process.env.JWT_SECRET;
      } else {
        process.env.JWT_SECRET = value;
      }
      expect(() => generateToken(1)).toThrow(/JWT_SECRET/);
    });

    it('issues a 60 day HS256 token that verifies only with the configured secret', () => {
      const token = loadGenerateToken()(123);
      const header = JSON.parse(Buffer.from(token.split('.')[0], 'base64url').toString());
      expect(header.alg).toBe('HS256');

      const decoded = jwt.verify(token, TEST_SECRET) as jwt.JwtPayload;
      expect(decoded.user.id).toBe(123);
      expect((decoded.exp as number) - (decoded.iat as number)).toBe(60 * 24 * 60 * 60);

      expect(() => jwt.verify(token, LEGACY_FALLBACK)).toThrow();
    });

    it('issues tokens that the real required middleware accepts (round trip)', async () => {
      const token = loadGenerateToken()(99);
      const { err, req } = await run(loadAuth().required, `Token ${token}`);
      expect(err).toBeUndefined();
      expect(req.auth?.user?.id).toBe(99);
    });
  });
});
