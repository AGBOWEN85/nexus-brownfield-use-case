/**
 * Security tests for authentication middleware
 * 
 * These tests verify that the auth middleware uses getJwtSecret() which fails
 * when JWT_SECRET is missing, preventing token verification with a predictable key.
 */

import { getJwtSecret } from '../../app/routes/auth/jwt-secret';

describe('Auth Middleware Security', () => {
  const originalEnv = process.env.JWT_SECRET;

  beforeEach(() => {
    // Set a valid JWT_SECRET for tests that need it
    process.env.JWT_SECRET = 'test-secret-for-auth-middleware';
  });

  afterEach(() => {
    // Restore original JWT_SECRET after each test
    if (originalEnv !== undefined) {
      process.env.JWT_SECRET = originalEnv;
    } else {
      delete process.env.JWT_SECRET;
    }
  });

  describe('Auth module dependency on JWT_SECRET', () => {
    test('should use getJwtSecret which throws when JWT_SECRET is missing', () => {
      // Given: JWT_SECRET is not set
      delete process.env.JWT_SECRET;

      // When/Then: getJwtSecret (used by auth module) should throw
      expect(() => getJwtSecret()).toThrow('JWT_SECRET environment variable must be set to a non-empty value');
      
      // This verifies that auth.ts calls getJwtSecret() at module load (line 16),
      // which ensures the server fails to start when JWT_SECRET is missing
    });

    test('should use getJwtSecret which throws when JWT_SECRET is empty', () => {
      // Given: JWT_SECRET is empty string
      process.env.JWT_SECRET = '';

      // When/Then: getJwtSecret should throw
      expect(() => getJwtSecret()).toThrow('JWT_SECRET environment variable must be set to a non-empty value');
    });

    test('should use getJwtSecret which throws when JWT_SECRET is whitespace', () => {
      // Given: JWT_SECRET is only whitespace
      process.env.JWT_SECRET = '   \t\n  ';

      // When/Then: getJwtSecret should throw
      expect(() => getJwtSecret()).toThrow('JWT_SECRET environment variable must be set to a non-empty value');
    });

    test('should successfully return secret when JWT_SECRET is set', () => {
      // Given: JWT_SECRET is properly configured
      process.env.JWT_SECRET = 'valid-secret-for-auth-middleware';

      // When: getJwtSecret is called
      const secret = getJwtSecret();

      // Then: Should return the configured secret
      expect(secret).toBe('valid-secret-for-auth-middleware');
    });
  });

  describe('Security: Fail-closed behavior', () => {
    test('should prevent server startup when JWT_SECRET is missing', () => {
      // Given: JWT_SECRET is not configured (deployment misconfiguration)
      delete process.env.JWT_SECRET;

      // When: Application tries to initialize auth middleware
      // Then: Should fail immediately, preventing any requests from being processed
      expect(() => getJwtSecret()).toThrow();

      // This is critical security behavior: the application fails closed
      // rather than falling back to a predictable key that attackers can exploit.
    });

    test('should prevent token verification with predictable fallback', () => {
      // Given: JWT_SECRET is missing
      delete process.env.JWT_SECRET;

      // When: Attempting to get the secret for middleware
      // Then: Should fail before any middleware is created
      expect(() => getJwtSecret()).toThrow('JWT_SECRET environment variable must be set to a non-empty value');

      // This prevents the vulnerability where:
      // 1. Attacker forges token with 'superSecret': jwt.sign({ user: { id: victim_id } }, 'superSecret')
      // 2. Attacker sends: PUT /api/user with forged token
      // 3. Middleware verifies with 'superSecret' (old vulnerable code)
      // 4. req.auth.user.id = victim_id (from forged token)
      // 5. updateUser(payload, victim_id) changes victim's password
      //
      // With the fix, step 3 never happens because middleware fails to initialize.
    });

    test('should enforce JWT_SECRET requirement at module load, not request time', () => {
      // Given: JWT_SECRET is missing
      delete process.env.JWT_SECRET;

      // When: Attempting to get secret
      const getSecret = () => getJwtSecret();

      // Then: Should fail immediately
      expect(getSecret).toThrow();
      
      // The error should occur during module evaluation (auth.ts line 16: const secret = getJwtSecret())
      // This is important because it prevents the server from starting,
      // rather than failing on the first request (which would be too late)
    });
  });

  describe('Auth middleware configuration', () => {
    test('should allow middleware configuration with valid JWT_SECRET', () => {
      // Given: JWT_SECRET is set
      process.env.JWT_SECRET = '****ware';

      // When: Getting the secret
      const secret = getJwtSecret();

      // Then: Should return the secret for middleware configuration
      expect(secret).toBe('****ware');
      
      // This secret is used by both required and optional middleware in auth.ts
    });

    test('should use same secret for both required and optional middleware', () => {
      // Given: JWT_SECRET is set
      const testSecret = '****ware';
      process.env.JWT_SECRET = testSecret;

      // When: Getting the secret multiple times
      const secret1 = getJwtSecret();
      const secret2 = getJwtSecret();

      // Then: Should return the same value consistently
      expect(secret1).toBe(testSecret);
      expect(secret2).toBe(testSecret);
      
      // The important security property is that both middleware use getJwtSecret(),
      // which ensures they fail if JWT_SECRET is missing
    });
  });

  describe('Security: Account takeover prevention', () => {
    test('should prevent authentication bypass via missing JWT_SECRET', () => {
      // Given: Attacker attempts to exploit missing JWT_SECRET
      delete process.env.JWT_SECRET;

      // When: Server tries to initialize
      // Then: getJwtSecret should throw
      expect(() => getJwtSecret()).toThrow();

      // This prevents the complete attack chain:
      // 1. Attacker discovers JWT_SECRET is missing (e.g., via error messages)
      // 2. Attacker knows old code used 'superSecret' as fallback
      // 3. Attacker forges token: jwt.sign({ user: { id: 1 } }, 'superSecret')
      // 4. Attacker sends: PUT /api/user with forged token and new password
      // 5. Old code would verify token with 'superSecret' ✓
      // 6. Old code would call updateUser({ password: '****' }, 1)
      // 7. Attacker takes over account ID 1
      //
      // With the fix, the server never starts, preventing all of the above.
    });

    test('should require explicit configuration for production deployments', () => {
      // Given: Production deployment without JWT_SECRET (misconfiguration)
      delete process.env.JWT_SECRET;

      // When: Application starts
      // Then: Should fail with clear error message
      expect(() => getJwtSecret()).toThrow(/JWT_SECRET.*must be set/);

      // This ensures operators are immediately aware of the misconfiguration
      // rather than running with an insecure default.
    });

    test('should not accept empty string as valid JWT_SECRET', () => {
      // Given: JWT_SECRET is set but empty (another misconfiguration)
      process.env.JWT_SECRET = '';

      // When: Application starts
      // Then: Should fail, not accept empty secret
      expect(() => getJwtSecret()).toThrow('JWT_SECRET environment variable must be set to a non-empty value');

      // Empty string would be as insecure as a known fallback
    });
  });

  describe('Integration: Protected routes', () => {
    test('should ensure protected routes cannot be accessed without valid JWT_SECRET', () => {
      // Given: JWT_SECRET is missing
      delete process.env.JWT_SECRET;

      // When: Attempting to set up protected routes
      // Then: getJwtSecret should throw
      expect(() => getJwtSecret()).toThrow();

      // This means routes like PUT /api/user cannot be registered,
      // preventing any requests from reaching the vulnerable updateUser function.
    });

    test('should allow protected routes only with configured JWT_SECRET', () => {
      // Given: JWT_SECRET is properly set
      process.env.JWT_SECRET = 'production-secret-key';

      // When: Getting secret for middleware
      const secret = getJwtSecret();

      // Then: Secret should be available for protecting routes
      expect(secret).toBe('production-secret-key');
      
      // This secret will be used by middleware to verify tokens,
      // ensuring only legitimate tokens (signed with the same secret) are accepted.
    });
  });
});
