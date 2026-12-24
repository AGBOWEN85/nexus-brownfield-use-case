/**
 * Returns the JWT signing secret from the environment.
 * Throws if JWT_SECRET is missing or blank, so the application fails closed
 * instead of using a predictable fallback key.
 */
export const getJwtSecret = (): string => {
  const secret = process.env.JWT_SECRET;
  if (!secret || secret.trim() === '') {
    throw new Error('JWT_SECRET environment variable must be set to a non-empty value');
  }
  return secret;
};

export default getJwtSecret;
