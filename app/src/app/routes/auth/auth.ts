import { expressjwt as jwt } from 'express-jwt';
import * as express from 'express';
import { getJwtSecret } from './jwt-secret';

const getTokenFromHeaders = (req: express.Request): string | null => {
  if (
    (req.headers.authorization && req.headers.authorization.split(' ')[0] === 'Token') ||
    (req.headers.authorization && req.headers.authorization.split(' ')[0] === 'Bearer')
  ) {
    return req.headers.authorization.split(' ')[1];
  }
  return null;
};

// Evaluated at module load so the server refuses to start without JWT_SECRET.
const secret = getJwtSecret();

const auth = {
  required: jwt({
    secret,
    getToken: getTokenFromHeaders,
    algorithms: ['HS256'],
  }),
  optional: jwt({
    secret,
    credentialsRequired: false,
    getToken: getTokenFromHeaders,
    algorithms: ['HS256'],
  }),
};

export default auth;
