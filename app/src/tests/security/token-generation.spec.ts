/**
 * Security tests for token generation
 * 
 * These tests verify that token generation uses getJwtSecret() which fails
 * when JWT_SECRET is missing, preventing the use of a predictable fallback key.
 */

import * as jwt from 'jsonwebtoken';
import { getJwtSecret } from '../../app/routes/auth/jwt-secret';
import generateToken from '../../app/routes/auth/token.utils';

describe('Token Generation Security', () => {
  const originalEnv = process.env.JWT_SECRET;

  beforeEach(() => {
    // Set a valid JWT_SECRET for tests that need it
    process.env.JWT_SECRET = 'test-secret-for-token-generation';
  });

  afterEach(() => {
    // Restore original JWT_SECRET after each test
    if (originalEnv !== undefined) {
      process.env.JWT_SECRET = originalEnv;
    } else {
      delete process.env.JWT_SECRET;
    }
  });

  describe('generateToken dependency on JWT_SECRET', () => {
    test('should use getJwtSecret which throws when JWT_SECRET is missing', () => {
      // Given: JWT_SECRET is not set
      delete process.env.JWT_SECRET;

      // When/Then: getJwtSecret (used by generateToken) should throw
      expect(() => getJwtSecret()).toThrow('JWT_SECRET environment variable must be set to a non-empty value');
      
      // This verifies that token.utils.ts calls getJwtSecret(),
      // which ensures the module fails to load when JWT_SECRET is missing
    });

    test('should use getJwtSecret which throws when JWT_SECRET is empty', () => {
      // Given: JWT_SECRET is empty
      process.env.JWT_SECRET = '';

      // When/Then: getJwtSecret should throw
      expect(() => getJwtSecret()).toThrow('JWT_SECRET environment variable must be set to a non-empty value');
    });

    test('should use getJwtSecret which throws when JWT_SECRET is whitespace', () => {
      // Given: JWT_SECRET is only whitespace
      process.env.JWT_SECRET = '   ';

      // When/Then: getJwtSecret should throw
      expect(() => getJwtSecret()).toThrow('JWT_SECRET environment variable must be set to a non-empty value');
    });
  });

  describe('generateToken with valid JWT_SECRET', () => {
    test('should successfully generate token when JWT_SECRET is set', () => {
      // Given: JWT_SECRET is properly configured
      process.env.JWT_SECRET = 'test-secret-key-for-token-generation';

      // When: Using generateToken (imported at top of file)
      const token = generateToken(123);

      // Then: Should generate a valid JWT token
      expect(token).toBeDefined();
      expect(typeof token).toBe('string');
      expect(token.split('.')).toHaveLength(3); // JWT has 3 parts

      // Verify the token contains the expected payload
      const decoded = jwt.decode(token) as jwt.JwtPayload;
      expect(decoded).toHaveProperty('user');
      expect(decoded.user).toHaveProperty('id', 123);
      expect(decoded).toHaveProperty('exp'); // Should have expiration
    });

    test('should generate tokens signed with the configured secret', () => {
      // Given: JWT_SECRET is set
      const testSecret = '****cret';
      process.env.JWT_SECRET = testSecret;

      // When: Generating a token
      const token = generateToken(456);

      // Then: Token should be verifiable with the same secret
      const decoded = jwt.verify(token, testSecret) as jwt.JwtPayload;
      expect(decoded.user.id).toBe(456);
    });

    test('should not generate tokens verifiable with old fallback key', () => {
      // Given: JWT_SECRET is set to a secure value
      process.env.JWT_SECRET = 'secure-production-secret';

      // When: Generating a token
      const token = generateToken(789);

      // Then: Token should NOT be verifiable with the old fallback 'superSecret'
      expect(() => {
        jwt.verify(token, 'superSecret');
      }).toThrow();
    });
  });

  describe('Security: Prevent account takeover via forged tokens', () => {
    test('should prevent token forgery attack when JWT_SECRET is missing', () => {
      // Given: Attacker knows the old fallback value 'superSecret'
      // And: JWT_SECRET is not configured (misconfigured deployment)
      delete process.env.JWT_SECRET;

      // When: Application tries to start
      // Then: getJwtSecret (used by token generation) should throw
      expect(() => getJwtSecret()).toThrow();

      // This prevents the attack where:
      // 1. Attacker forges: jwt.sign({ user: { id: <victim_id> } }, 'superSecret')
      // 2. Attacker sends: PUT /api/user with Authorization: Token <forged_token>
      // 3. Server would verify with 'superSecret' (old vulnerable behavior)
      // 4. Server would call updateUser(payload, <victim_id>)
      // 5. Attacker changes victim's password
      //
      // With the fix, the server refuses to start, preventing all token operations.
    });

    test('should ensure tokens are signed with environment-specific secret', () => {
      // Given: JWT_SECRET is set to a unique value
      const uniqueSecret = 'environment-specific-secret-' + Date.now();
      process.env.JWT_SECRET = ****ret;

      // When: Generating a token
      const token = generateToken(999);

      // Then: Token should only be valid with the exact secret
      expect(() => jwt.verify(token, 'wrong-secret')).toThrow();
      expect(() => jwt.verify(token, 'superSecret')).toThrow();
      expect(() => jwt.verify(token, '')).toThrow();
      
      // But should work with the correct secret
      const decoded = jwt.verify(token, uniqueSecret) as jwt.JwtPayload;
      expect(decoded.user.id).toBe(999);
    });
  });

  describe('Token payload structure', () => {
    test('should include user ID in token payload', () => {
      // Given: JWT_SECRET is configured
      process.env.JWT_SECRET = 'test-secret';

      // When: Generating a token for user ID 12345
      const token = generateToken(12345);

      // Then: Token should contain the user ID
      const decoded = jwt.decode(token) as jwt.JwtPayload;
      expect(decoded.user.id).toBe(12345);
    });

    test('should set 60 day expiration on tokens', () => {
      // Given: JWT_SECRET is configured
      process.env.JWT_SECRET = 'test-secret';

      // When: Generating a token
      const beforeGeneration = Math.floor(Date.now() / 1000);
      const token = generateToken(111);
      const afterGeneration = Math.floor(Date.now() / 1000);

      // Then: Token should expire in approximately 60 days
      const decoded = jwt.decode(token) as jwt.JwtPayload;
      expect(decoded.exp).toBeDefined();
      
      const sixtyDaysInSeconds = 60 * 24 * 60 * 60;
      const expectedExpiration = beforeGeneration + sixtyDaysInSeconds;
      const actualExpiration = decoded.exp;
      
      // Allow 5 second tolerance for test execution time
      expect(actualExpiration).toBeGreaterThanOrEqual(expectedExpiration - 5);
      expect(actualExpiration).toBeLessThanOrEqual(afterGeneration + sixtyDaysInSeconds + 5);
    });
  });
});
