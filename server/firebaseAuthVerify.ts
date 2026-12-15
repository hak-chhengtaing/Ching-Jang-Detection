import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { NextFunction, Request, Response } from 'express';
import { verifySignedSessionToken } from './authStore';

const GOOGLE_CERTS_URL =
  'https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com';

export const ADMIN_EMAIL = 'lyychhengtaing@gmail.com';
export const SESSION_COOKIE_NAME = 'komnot_session';

interface FirebaseProjectConfig {
  projectId: string;
}

function loadFirebaseProjectId(): string {
  try {
    const cfgPath = path.resolve(process.cwd(), 'firebase-applet-config.json');
    const parsed = JSON.parse(fs.readFileSync(cfgPath, 'utf8')) as FirebaseProjectConfig;
    return parsed.projectId || '';
  } catch {
    return '';
  }
}

const FIREBASE_PROJECT_ID = loadFirebaseProjectId();

let cachedCerts: Record<string, string> = {};
let certsExpiresAt = 0;

async function getGooglePublicCerts(forceRefresh = false): Promise<Record<string, string>> {
  const now = Date.now();
  if (!forceRefresh && now < certsExpiresAt && Object.keys(cachedCerts).length > 0) {
    return cachedCerts;
  }

  const res = await fetch(GOOGLE_CERTS_URL);
  if (!res.ok) {
    throw new Error(`Failed to fetch Google Firebase public keys (HTTP ${res.status})`);
  }

  const cacheControl = res.headers.get('cache-control') || '';
  const maxAgeMatch = cacheControl.match(/max-age=(\d+)/i);
  const ttlMs = maxAgeMatch ? Number(maxAgeMatch[1]) * 1000 : 300_000;

  const certs = (await res.json()) as Record<string, string>;
  cachedCerts = certs;
  certsExpiresAt = now + Math.max(60_000, ttlMs);
  return certs;
}

function decodeBase64UrlJson<T>(segment: string): T {
  try {
    const padded = segment.replace(/-/g, '+').replace(/_/g, '/');
    const json = Buffer.from(padded, 'base64').toString('utf8');
    return JSON.parse(json) as T;
  } catch {
    throw new Error('Invalid JWT token segment.');
  }
}

export function parseCookieHeader(header: string | undefined): Record<string, string> {
  const cookies: Record<string, string> = {};
  if (!header) return cookies;
  for (const part of header.split(';')) {
    const eqIdx = part.indexOf('=');
    if (eqIdx <= 0) continue;
    const key = part.slice(0, eqIdx).trim();
    const val = part.slice(eqIdx + 1).trim();
    try {
      cookies[key] = decodeURIComponent(val);
    } catch {
      cookies[key] = val;
    }
  }
  return cookies;
}

export interface VerifiedFirebaseUser {
  uid: string;
  email: string | null;
  emailVerified: boolean;
  isAdmin: boolean;
  name?: string;
  picture?: string;
  provider?: 'google' | 'firebase';
  authSource: 'bearer' | 'cookie';
}

interface JwtHeader {
  alg?: string;
  kid?: string;
}

interface JwtClaims {
  aud?: string;
  iss?: string;
  sub?: string;
  user_id?: string;
  email?: string;
  email_verified?: boolean;
  name?: string;
  picture?: string;
  firebase?: {
    sign_in_provider?: string;
  };
  exp?: number;
  iat?: number;
  auth_time?: number;
}

/**
 * Cryptographically verifies a Firebase Auth ID token against Google's X.509 public
 * certificates (RS256) and validates audience, issuer, subject, and expiration.
 */
export async function verifyFirebaseIdToken(token: string): Promise<VerifiedFirebaseUser> {
  if (!FIREBASE_PROJECT_ID) {
    throw new Error('Firebase project configuration missing on server.');
  }
  const parts = token.split('.');
  if (parts.length !== 3) {
    throw new Error('Malformed Bearer token.');
  }

  const [headerB64, payloadB64, signatureB64] = parts;
  const header = decodeBase64UrlJson<JwtHeader>(headerB64);
  if (header.alg !== 'RS256' || !header.kid) {
    throw new Error('Unsupported or unsigned token header.');
  }

  let certs = await getGooglePublicCerts(false);
  let certPem = certs[header.kid];
  if (!certPem) {
    certs = await getGooglePublicCerts(true);
    certPem = certs[header.kid];
  }
  if (!certPem) {
    throw new Error('Unknown Firebase signing key ID.');
  }

  const verifier = crypto.createVerify('RSA-SHA256');
  verifier.update(`${headerB64}.${payloadB64}`);
  verifier.end();
  const signatureBytes = Buffer.from(
    signatureB64.replace(/-/g, '+').replace(/_/g, '/'),
    'base64'
  );
  if (!verifier.verify(certPem, signatureBytes)) {
    throw new Error('Invalid Firebase ID token signature.');
  }

  const claims = decodeBase64UrlJson<JwtClaims>(payloadB64);
  const nowSec = Math.floor(Date.now() / 1000);

  if (claims.aud !== FIREBASE_PROJECT_ID) {
    throw new Error('Token audience mismatch.');
  }
  if (claims.iss !== `https://securetoken.google.com/${FIREBASE_PROJECT_ID}`) {
    throw new Error('Token issuer mismatch.');
  }
  if (!claims.sub || typeof claims.sub !== 'string' || claims.sub.length > 128) {
    throw new Error('Token subject missing or invalid.');
  }
  if (claims.user_id && claims.user_id !== claims.sub) {
    throw new Error('Token subject and user_id mismatch.');
  }
  if (typeof claims.exp !== 'number' || claims.exp <= nowSec) {
    throw new Error('Firebase session token has expired.');
  }
  if (typeof claims.iat !== 'number' || claims.iat > nowSec + 300) {
    throw new Error('Token issued-at timestamp is invalid.');
  }

  const email = typeof claims.email === 'string' ? claims.email : null;
  const emailVerified = Boolean(claims.email_verified);
  const isAdmin =
    emailVerified && Boolean(email) && email!.toLowerCase() === ADMIN_EMAIL.toLowerCase();
  const signInProvider = claims.firebase?.sign_in_provider;

  return {
    uid: claims.sub,
    email,
    emailVerified,
    isAdmin,
    name: typeof claims.name === 'string' ? claims.name.trim() : undefined,
    picture: typeof claims.picture === 'string' ? claims.picture : undefined,
    provider: signInProvider === 'google.com' ? 'google' : 'firebase',
    authSource: 'bearer',
  };
}

export interface AuthenticatedRequest extends Request {
  firebaseUser?: VerifiedFirebaseUser;
}

export function isCsrfSafeMutation(req: Request): boolean {
  // Non-mutating methods are safe
  if (req.method === 'GET' || req.method === 'HEAD' || req.method === 'OPTIONS') {
    return true;
  }
  // Requests carrying an explicit Bearer token are immune to cookie CSRF
  const authHeader = req.headers.authorization;
  if (authHeader && authHeader.startsWith('Bearer ')) {
    return true;
  }
  const origin = req.get('origin');
  const expectedHost = (req.get('x-forwarded-host') || req.get('host') || '').toLowerCase();
  if (origin && expectedHost) {
    try {
      return new URL(origin).host.toLowerCase() === expectedHost;
    } catch {
      return false;
    }
  }
  // Allow same-origin requests with explicit X-Requested-With header when Origin is absent in server-side tests
  return req.get('x-requested-with') === 'XMLHttpRequest' || !req.get('cookie');
}

async function resolveAuthenticatedUser(req: Request): Promise<VerifiedFirebaseUser | null> {
  const authHeader = req.headers.authorization;
  if (authHeader !== undefined) {
    if (!authHeader.startsWith('Bearer ')) {
      throw new Error('Malformed Authorization header.');
    }
    const token = authHeader.slice('Bearer '.length).trim();
    if (!token) {
      throw new Error('Empty Bearer token.');
    }
    return verifyFirebaseIdToken(token);
  }

  const cookies = parseCookieHeader(req.headers.cookie);
  const sessionCookie = cookies[SESSION_COOKIE_NAME];
  if (!sessionCookie) {
    return null;
  }

  const verifiedCookie = verifySignedSessionToken(sessionCookie);
  const isAdmin =
    verifiedCookie.emailVerified &&
    verifiedCookie.email.toLowerCase() === ADMIN_EMAIL.toLowerCase();
  return {
    uid: verifiedCookie.uid,
    email: verifiedCookie.email,
    emailVerified: verifiedCookie.emailVerified,
    isAdmin,
    name: verifiedCookie.name,
    picture: verifiedCookie.picture,
    provider: verifiedCookie.provider,
    authSource: 'cookie',
  };
}

export async function requireFirebaseAuth(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    const user = await resolveAuthenticatedUser(req);
    if (!user) {
      res.status(401).json({ error: 'Authentication required. Provide a valid Bearer token or session.' });
      return;
    }
    if (!user.emailVerified) {
      res.status(403).json({ error: 'Verified email address is required.' });
      return;
    }
    if (user.authSource === 'cookie' && !isCsrfSafeMutation(req)) {
      res.status(403).json({ error: 'Cross-site mutation blocked by CSRF protection.' });
      return;
    }
    req.firebaseUser = user;
    next();
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Invalid or expired authentication token.';
    res.status(401).json({ error: msg });
  }
}

export async function requireFirebaseAdmin(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  await requireFirebaseAuth(req, res, () => {
    if (!req.firebaseUser?.isAdmin) {
      res.status(403).json({ error: 'Administrator privileges are required.' });
      return;
    }
    next();
  });
}

export async function optionalFirebaseAuth(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  const authHeader = req.headers.authorization;
  if (!authHeader) {
    const cookies = parseCookieHeader(req.headers.cookie);
    if (cookies[SESSION_COOKIE_NAME]) {
      try {
        req.firebaseUser = (await resolveAuthenticatedUser(req)) ?? undefined;
      } catch {
        // Ignore stale cookie on optional endpoints
      }
    }
    next();
    return;
  }
  if (!authHeader.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Malformed Authorization header.' });
    return;
  }
  const token = authHeader.slice('Bearer '.length).trim();
  if (!token) {
    res.status(401).json({ error: 'Empty Bearer token.' });
    return;
  }
  try {
    req.firebaseUser = await verifyFirebaseIdToken(token);
    next();
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Invalid authentication token.';
    res.status(401).json({ error: msg });
  }
}
