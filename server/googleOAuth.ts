import crypto from 'node:crypto';
import type { Request } from 'express';

const GOOGLE_OAUTH_CERTS_URL = 'https://www.googleapis.com/oauth2/v3/certs';
const GOOGLE_AUTH_ENDPOINT = 'https://accounts.google.com/o/oauth2/v2/auth';
const GOOGLE_TOKEN_ENDPOINT = 'https://oauth2.googleapis.com/token';

let cachedOAuthCerts: Record<string, string> = {};
let oAuthCertsExpiresAt = 0;

export function getGoogleOAuthConfig(): {
  enabled: boolean;
  clientId: string;
  clientSecret: string;
} {
  const clientId = process.env.GOOGLE_CLIENT_ID?.trim() || '';
  const clientSecret = process.env.GOOGLE_CLIENT_SECRET?.trim() || '';
  const isPlaceholder = (val: string) =>
    !val || val.startsWith('MY_') || val.startsWith('YOUR_');
  return {
    enabled: !isPlaceholder(clientId) && !isPlaceholder(clientSecret),
    clientId,
    clientSecret,
  };
}

export function resolveGoogleCallbackUrl(req: Request): string {
  const appUrl = process.env.APP_URL?.trim();
  if (appUrl && appUrl !== 'MY_APP_URL') {
    try {
      return new URL('/api/auth/google/callback', appUrl).toString();
    } catch {
      // Fallback to request host
    }
  }
  const host = req.get('x-forwarded-host') || req.get('host') || 'localhost:3000';
  const proto = req.get('x-forwarded-proto') || req.protocol || 'http';
  return `${proto}://${host}/api/auth/google/callback`;
}

export function sanitizePostLoginRedirect(rawRedirect: unknown): string {
  if (typeof rawRedirect !== 'string') return '/';
  const trimmed = rawRedirect.trim();
  // Only allow safe local relative paths starting with '/' (block '//evil.com' or full URLs)
  if (!trimmed.startsWith('/') || trimmed.startsWith('//') || trimmed.includes('\\')) {
    return '/';
  }
  return trimmed.slice(0, 200);
}

export interface GoogleOAuthStateCookie {
  state: string;
  nonce: string;
  redirectTo: string;
  mode: 'popup' | 'redirect';
  iat: number;
}

const EPHEMERAL_STATE_KEY = crypto.randomBytes(32);

function getStateSecret(): Buffer {
  const configured = process.env.SESSION_SECRET?.trim();
  if (configured && configured.length >= 16) {
    return crypto.createHash('sha256').update(`state:${configured}`).digest();
  }
  return EPHEMERAL_STATE_KEY;
}

export function signOAuthStateCookie(payload: GoogleOAuthStateCookie): string {
  const b64 = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', getStateSecret()).update(b64).digest('base64url');
  return `${b64}.${sig}`;
}

export function verifyOAuthStateCookie(cookieVal: string): GoogleOAuthStateCookie {
  const parts = cookieVal.split('.');
  if (parts.length !== 2) throw new Error('Invalid OAuth state cookie.');
  const [b64, sigB64] = parts;
  const expected = crypto.createHmac('sha256', getStateSecret()).update(b64).digest();
  const actual = Buffer.from(sigB64, 'base64url');
  if (expected.length !== actual.length || !crypto.timingSafeEqual(expected, actual)) {
    throw new Error('OAuth state signature mismatch.');
  }
  const parsed = JSON.parse(Buffer.from(b64, 'base64url').toString('utf8')) as GoogleOAuthStateCookie;
  if (!parsed.state || !parsed.nonce || Date.now() - parsed.iat > 10 * 60_000) {
    throw new Error('OAuth state expired.');
  }
  return parsed;
}

export function buildGoogleAuthorizationUrl(params: {
  clientId: string;
  redirectUri: string;
  state: string;
  nonce: string;
}): string {
  const url = new URL(GOOGLE_AUTH_ENDPOINT);
  url.searchParams.set('client_id', params.clientId);
  url.searchParams.set('redirect_uri', params.redirectUri);
  url.searchParams.set('response_type', 'code');
  url.searchParams.set('scope', 'openid email profile');
  url.searchParams.set('state', params.state);
  url.searchParams.set('nonce', params.nonce);
  url.searchParams.set('prompt', 'select_account');
  url.searchParams.set('access_type', 'online');
  return url.toString();
}

async function getGoogleOAuthCerts(forceRefresh = false): Promise<Record<string, string>> {
  const now = Date.now();
  if (!forceRefresh && now < oAuthCertsExpiresAt && Object.keys(cachedOAuthCerts).length > 0) {
    return cachedOAuthCerts;
  }
  const res = await fetch(GOOGLE_OAUTH_CERTS_URL);
  if (!res.ok) {
    throw new Error(`Failed fetching Google OAuth certificates (HTTP ${res.status}).`);
  }
  const cacheControl = res.headers.get('cache-control') || '';
  const maxAgeMatch = cacheControl.match(/max-age=(\d+)/i);
  const ttlMs = maxAgeMatch ? Number(maxAgeMatch[1]) * 1000 : 300_000;
  const certs = (await res.json()) as Record<string, string>;
  cachedOAuthCerts = certs;
  oAuthCertsExpiresAt = now + Math.max(60_000, ttlMs);
  return certs;
}

function decodeBase64UrlJson<T>(segment: string): T {
  const padded = segment.replace(/-/g, '+').replace(/_/g, '/');
  return JSON.parse(Buffer.from(padded, 'base64').toString('utf8')) as T;
}

export interface VerifiedGoogleIdentity {
  sub: string;
  email: string;
  emailVerified: boolean;
  name: string;
  picture?: string;
}

export async function verifyGoogleOAuthIdToken(
  idToken: string,
  expectedClientId: string,
  expectedNonce?: string
): Promise<VerifiedGoogleIdentity> {
  const parts = idToken.split('.');
  if (parts.length !== 3) {
    throw new Error('Malformed Google ID token.');
  }
  const [headerB64, payloadB64, sigB64] = parts;
  const header = decodeBase64UrlJson<{ alg?: string; kid?: string }>(headerB64);
  if (header.alg !== 'RS256' || !header.kid) {
    throw new Error('Unsupported Google ID token algorithm or missing key ID.');
  }

  let certs = await getGoogleOAuthCerts(false);
  let certPem = certs[header.kid];
  if (!certPem) {
    certs = await getGoogleOAuthCerts(true);
    certPem = certs[header.kid];
  }
  if (!certPem) {
    throw new Error('Unknown Google OAuth signing key ID.');
  }

  const verifier = crypto.createVerify('RSA-SHA256');
  verifier.update(`${headerB64}.${payloadB64}`);
  verifier.end();
  const sigBytes = Buffer.from(sigB64.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
  if (!verifier.verify(certPem, sigBytes)) {
    throw new Error('Invalid Google ID token signature.');
  }

  const claims = decodeBase64UrlJson<{
    iss?: string;
    aud?: string;
    sub?: string;
    email?: string;
    email_verified?: boolean;
    name?: string;
    picture?: string;
    nonce?: string;
    exp?: number;
    iat?: number;
  }>(payloadB64);

  const nowSec = Math.floor(Date.now() / 1000);
  if (claims.iss !== 'https://accounts.google.com' && claims.iss !== 'accounts.google.com') {
    throw new Error('Google ID token issuer mismatch.');
  }
  if (claims.aud !== expectedClientId) {
    throw new Error('Google ID token audience mismatch.');
  }
  if (!claims.sub || !claims.email) {
    throw new Error('Google ID token missing subject or email.');
  }
  if (claims.email_verified !== true) {
    throw new Error('Google account email must be verified.');
  }
  if (typeof claims.exp !== 'number' || claims.exp <= nowSec) {
    throw new Error('Google ID token has expired.');
  }
  if (typeof claims.iat !== 'number' || claims.iat > nowSec + 300) {
    throw new Error('Google ID token issued-at timestamp is invalid.');
  }
  if (expectedNonce && claims.nonce !== expectedNonce) {
    throw new Error('Google ID token nonce mismatch.');
  }

  return {
    sub: claims.sub,
    email: claims.email,
    emailVerified: true,
    name: claims.name?.trim() || claims.email.split('@')[0],
    picture: claims.picture,
  };
}

export async function exchangeGoogleAuthCode(params: {
  code: string;
  clientId: string;
  clientSecret: string;
  redirectUri: string;
  expectedNonce?: string;
}): Promise<VerifiedGoogleIdentity> {
  const body = new URLSearchParams({
    code: params.code,
    client_id: params.clientId,
    client_secret: params.clientSecret,
    redirect_uri: params.redirectUri,
    grant_type: 'authorization_code',
  });

  const res = await fetch(GOOGLE_TOKEN_ENDPOINT, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: body.toString(),
  });
  const json = (await res.json()) as {
    id_token?: string;
    error?: string;
    error_description?: string;
  };
  if (!res.ok || !json.id_token) {
    throw new Error(json.error_description || json.error || `Google token exchange failed (HTTP ${res.status}).`);
  }

  return verifyGoogleOAuthIdToken(json.id_token, params.clientId, params.expectedNonce);
}
