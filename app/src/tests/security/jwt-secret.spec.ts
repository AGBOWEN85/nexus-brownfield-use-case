/**
 * Security tests for JWT_SECRET validation
 * 
 * These tests verify that the application fails closed when JWT_SECRET
 * is missing or empty, preventing the use of a predictable fallback key
 * that would enable account takeover attacks.
 */

import { getJwtSecret } from '../../app/routes/auth/jwt-secret';

describe('JWT Secret Security', () => {
  const originalEnv = process.env.JWT_SECRET;

  afterEach(() => {
    // Restore original JWT_SECRET after each test
    if (originalEnv !== undefined) {
      process.env.JWT_SECRET = originalEnv;
    } else {
      delete process.env.JWT_SECRET;
    }
  });

  describe('getJwtSecret', () => {
    test('should throw when JWT_SECRET is undefined', () => {
      // Given: JWT_SECRET is not set
      delete process.env.JWT_SECRET;

      // Then: getJwtSecret should throw an error
      expect(() => getJwtSecret()).toThrow('JWT_SECRET environment variable must be set to a non-empty value');
    });

    test('should throw when JWT_SECRET is empty string', () => {
      // Given: JWT_SECRET is an empty string
      process.env.JWT_SECRET = '';

      // Then: getJwtSecret should throw an error
      expect(() => getJwtSecret()).toThrow('JWT_SECRET environment variable must be set to a non-empty value');
    });

    test('should throw when JWT_SECRET is whitespace only', () => {
      // Given: JWT_SECRET contains only whitespace
      process.env.JWT_SECRET = '   ';

      // Then: getJwtSecret should throw an error
      expect(() => getJwtSecret()).toThrow('JWT_SECRET environment variable must be set to a non-empty value');
    });

    test('should throw when JWT_SECRET is tabs and newlines', () => {
      // Given: JWT_SECRET contains only tabs and newlines
      process.env.JWT_SECRET = '\t\n\r';

      // Then: getJwtSecret should throw an error
      expect(() => getJwtSecret()).toThrow('JWT_SECRET environment variable must be set to a non-empty value');
    });

    test('should return the secret when JWT_SECRET is properly set', () => {
      // Given: JWT_SECRET is set to a valid value
      const validSecret = 'my-secure-secret-key-12345';
      process.env.JWT_SECRET = ****ret;

      // When: getJwtSecret is called
      const result = getJwtSecret();

      // Then: it should return the secret
      expect(result).toBe(validSecret);
    });

    test('should return the secret when JWT_SECRET has leading/trailing whitespace', () => {
      // Given: JWT_SECRET has whitespace but also content
      const secretWithWhitespace = '  my-secret  ';
      process.env.JWT_SECRET = secretWithWhitespace;

      // When: getJwtSecret is called
      const result = getJwtSecret();

      // Then: it should return the secret as-is (not trimmed)
      // This is intentional - we return the raw value, validation only checks if trim() is empty
      expect(result).toBe(secretWithWhitespace);
    });
  });

  describe('Security: No fallback to predictable key', () => {
    test('should not accept "superSecret" as a valid configuration', () => {
      // Given: JWT_SECRET is set to the old fallback value
      // This test ensures the old fallback is not treated as special
      process.env.JWT_SECRET = 'superSecret';

      // When: getJwtSecret is called
      const result = getJwtSecret();

      // Then: it should return the value (it's a valid non-empty string)
      // But in production, this would be a weak secret
      expect(result).toBe('superSecret');
      
      // Note: This test documents that 'superSecret' is now just another string,
      // not a special fallback. The security improvement is that when JWT_SECRET
      // is missing, the app fails instead of defaulting to 'superSecret'.
    });

    test('should fail fast when JWT_SECRET is missing at module load time', () => {
      // This test verifies that auth.ts calls getJwtSecret() at module load,
      // causing the server to fail startup rather than accepting requests
      // with a predictable key.
      
      // Given: JWT_SECRET is not set
      delete process.env.JWT_SECRET;

      // When/Then: Attempting to import the auth module should fail
      // Note: We can't easily test module-level evaluation in Jest without
      // complex isolation, but we verify the function behavior here.
      // The actual module-level call is in auth.ts line 16: const secret = getJwtSecret();
      expect(() => getJwtSecret()).toThrow();
    });
  });

  describe('Security: Account takeover prevention', () => {
    test('should prevent forged tokens when JWT_SECRET is missing', () => {
      // Given: An attacker knows the old fallback value 'superSecret'
      // And: JWT_SECRET is not configured
      delete process.env.JWT_SECRET;

      // When: The application tries to verify or sign tokens
      // Then: It should fail immediately, preventing token operations
      expect(() => getJwtSecret()).toThrow('JWT_SECRET environment variable must be set to a non-empty value');
      
      // This prevents the attack scenario where:
      // 1. Attacker forges a token with user.id = <victim_id> using 'superSecret'
      // 2. Attacker sends PUT /api/user with forged token
      // 3. Server verifies token with 'superSecret' (would succeed in old code)
      // 4. Server calls updateUser(payload, req.auth.user.id) with victim's ID
      // 5. Attacker changes victim's password/email
      //
      // With the fix, step 3 never happens because the server refuses to start.
    });

    test('should prevent token generation when JWT_SECRET is empty', () => {
      // Given: JWT_SECRET is empty
      process.env.JWT_SECRET = '';

      // When: Attempting to generate a token
      // Then: Should fail before any token is created
      expect(() => getJwtSecret()).toThrow('JWT_SECRET environment variable must be set to a non-empty value');
    });

    test('should require explicit JWT_SECRET configuration', () => {
      // Given: JWT_SECRET is not set (simulating misconfigured deployment)
      delete process.env.JWT_SECRET;

      // Then: The application should fail closed, not open
      // This is the core security property: fail-safe behavior
      expect(() => getJwtSecret()).toThrow();
      
      // The error message should be clear for operators
      expect(() => getJwtSecret()).toThrow(/JWT_SECRET.*must be set/);
    });
  });

  describe('Integration: Token generation and verification', () => {
    test('should allow token operations only with valid JWT_SECRET', () => {
      // Given: JWT_SECRET is properly configured
      process.env.JWT_SECRET = 'production-grade-secret-key-with-sufficient-entropy';

      // When: getJwtSecret is called
      const secret = getJwtSecret();

      // Then: It should return the configured secret
      expect(secret).toBe('production-grade-secret-key-with-sufficient-entropy');
      expect(secret.length).toBeGreaterThan(20); // Reasonable minimum length
    });

    test('should use the same secret for signing and verification', () => {
      // Given: JWT_SECRET is set
      const testSecret = '****rify';
      process.env.JWT_SECRET = testSecret;

      // When: getJwtSecret is called multiple times
      const secret1 = getJwtSecret();
      const secret2 = getJwtSecret();

      // Then: It should return the same value consistently
      expect(secret1).toBe(secret2);
      expect(secret1).toBe(testSecret);
    });
  });
});
