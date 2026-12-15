import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import express, { type NextFunction, type Request, type Response } from 'express';
import multer from 'multer';
import {
  scanMessageTarget,
  scanUploadedFileTarget,
  scanUrlTarget,
} from './server/scannerOrchestrator';
import {
  getApiTelemetrySnapshot,
  probeAllExternalApis,
} from './server/threatIntelService';
import {
  handleTelegramUpdate,
  startTelegramPollingIfConfigured,
} from './server/telegramBot';
import { MAX_UPLOAD_BYTES } from './server/fileInspector';
import {
  ADMIN_EMAIL,
  isCsrfSafeMutation,
  optionalFirebaseAuth,
  parseCookieHeader,
  requireFirebaseAdmin,
  requireFirebaseAuth,
  SESSION_COOKIE_NAME,
  type AuthenticatedRequest,
} from './server/firebaseAuthVerify';
import {
  authAccountStore,
  createSignedSessionToken,
  type AuthAccountStore,
} from './server/authStore';
import {
  buildGoogleAuthorizationUrl,
  exchangeGoogleAuthCode,
  getGoogleOAuthConfig,
  resolveGoogleCallbackUrl,
  sanitizePostLoginRedirect,
  signOAuthStateCookie,
  verifyOAuthStateCookie,
} from './server/googleOAuth';
import {
  buildContentDispositionHeader,
  decodeMultipartFilename,
  sanitizePreservedFilename,
} from './src/shared/filenameUtils';
import { formatTextReport } from './src/shared/i18n';
import type { Language, ScanReport } from './src/shared/types';

dotenv.config();

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = 3000;
const OAUTH_STATE_COOKIE = 'komnot_oauth_state';
const SESSION_MAX_AGE_SEC = 60 * 60 * 24 * 7; // 7 days

const upload = multer({
  storage: multer.memoryStorage(),
  limits: {
    fileSize: MAX_UPLOAD_BYTES,
    files: 1,
  },
});

// Bounded per-IP sliding-window rate limiter with periodic cleanup to prevent memory leaks
const rateBuckets = new Map<string, number[]>();
const RATE_LIMIT = Number(process.env.SCAN_RATE_LIMIT_PER_MIN || 30);
const MAX_RATE_BUCKET_KEYS = 5000;

function cleanupRateBuckets(now = Date.now()) {
  const windowMs = 60_000;
  for (const [ip, timestamps] of rateBuckets.entries()) {
    const active = timestamps.filter((ts) => now - ts < windowMs);
    if (active.length === 0) {
      rateBuckets.delete(ip);
    } else if (active.length !== timestamps.length) {
      rateBuckets.set(ip, active);
    }
  }
}

const rateCleanupTimer = setInterval(() => cleanupRateBuckets(), 60_000);
rateCleanupTimer.unref();

function rateLimitMiddleware(req: Request, res: Response, next: NextFunction) {
  const ip = req.ip || 'unknown';
  const now = Date.now();
  const windowMs = 60_000;
  if (rateBuckets.size >= MAX_RATE_BUCKET_KEYS && !rateBuckets.has(ip)) {
    cleanupRateBuckets(now);
    if (rateBuckets.size >= MAX_RATE_BUCKET_KEYS) {
      const oldestKey = rateBuckets.keys().next().value;
      if (oldestKey) rateBuckets.delete(oldestKey);
    }
  }
  const timestamps = (rateBuckets.get(ip) ?? []).filter((ts) => now - ts < windowMs);
  if (timestamps.length >= RATE_LIMIT) {
    res.status(429).json({
      error: 'Too many scan requests. Please wait a minute before trying again.',
    });
    return;
  }
  timestamps.push(now);
  rateBuckets.set(ip, timestamps);
  next();
}

function getAllowedOrigins(req: Request): Set<string> {
  const allowed = new Set<string>([
    'http://localhost:3000',
    'http://127.0.0.1:3000',
  ]);
  const appUrl = process.env.APP_URL?.trim();
  if (appUrl && appUrl !== 'MY_APP_URL') {
    try {
      allowed.add(new URL(appUrl).origin);
    } catch {
      // Ignore malformed APP_URL
    }
  }
  const host = req.get('x-forwarded-host') || req.get('host');
  const proto = req.get('x-forwarded-proto') || req.protocol || 'http';
  if (host) {
    allowed.add(`${proto}://${host}`);
  }
  return allowed;
}

function corsMiddleware(req: Request, res: Response, next: NextFunction) {
  const origin = req.get('origin');
  if (origin) {
    const allowed = getAllowedOrigins(req);
    if (!allowed.has(origin)) {
      res.status(403).json({ error: 'Cross-origin request blocked by CORS policy.' });
      return;
    }
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Access-Control-Allow-Credentials', 'true');
    res.setHeader('Vary', 'Origin');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PATCH, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-Requested-With');
  }
  if (req.method === 'OPTIONS') {
    res.status(204).end();
    return;
  }
  next();
}

function appendSetCookie(res: Response, cookieLine: string) {
  const prev = res.getHeader('Set-Cookie');
  if (!prev) {
    res.setHeader('Set-Cookie', cookieLine);
  } else if (Array.isArray(prev)) {
    res.setHeader('Set-Cookie', [...prev, cookieLine]);
  } else {
    res.setHeader('Set-Cookie', [String(prev), cookieLine]);
  }
}

function setSessionCookie(res: Response, token: string, maxAgeSec = SESSION_MAX_AGE_SEC) {
  appendSetCookie(
    res,
    `${SESSION_COOKIE_NAME}=${encodeURIComponent(token)}; Path=/; Max-Age=${maxAgeSec}; HttpOnly; Secure; SameSite=None; Partitioned`
  );
}

function clearSessionCookie(res: Response) {
  appendSetCookie(
    res,
    `${SESSION_COOKIE_NAME}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=None; Partitioned`
  );
}

function setOAuthStateCookie(res: Response, value: string, maxAgeSec = 600) {
  appendSetCookie(
    res,
    `${OAUTH_STATE_COOKIE}=${encodeURIComponent(value)}; Path=/; Max-Age=${maxAgeSec}; HttpOnly; Secure; SameSite=None; Partitioned`
  );
}

function clearOAuthStateCookie(res: Response) {
  appendSetCookie(
    res,
    `${OAUTH_STATE_COOKIE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=None; Partitioned`
  );
}

function isValidScanReportPayload(candidate: unknown): candidate is ScanReport {
  if (!candidate || typeof candidate !== 'object') return false;
  const r = candidate as Partial<ScanReport>;
  return (
    typeof r.scanId === 'string' &&
    r.scanId.length > 0 &&
    typeof r.target === 'string' &&
    typeof r.scanType === 'string' &&
    typeof r.riskScore === 'number' &&
    typeof r.riskLevel === 'string' &&
    typeof r.detectionStatus === 'string' &&
    Array.isArray(r.evidence) &&
    Array.isArray(r.threatIntel) &&
    typeof r.recommendationEn === 'string' &&
    typeof r.recommendationKm === 'string' &&
    typeof r.limitationsEn === 'string' &&
    typeof r.limitationsKm === 'string'
  );
}

export interface CreateAppOptions {
  accountStore?: AuthAccountStore;
  googleCodeExchanger?: typeof exchangeGoogleAuthCode;
}

export function createApp(options?: CreateAppOptions) {
  const accounts = options?.accountStore ?? authAccountStore;
  const exchangeCodeFn = options?.googleCodeExchanger ?? exchangeGoogleAuthCode;
  const app = express();
  app.set('trust proxy', 1);

  // Security headers & strict CORS
  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    next();
  });
  app.use(corsMiddleware);

  app.use(express.json({ limit: '1mb' }));

  app.get('/api/health', (_req, res) => {
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.json({
      status: 'ok',
      service: 'Ching Jang Detection',
      timestamp: new Date().toISOString(),
    });
  });

  // Public safe API readiness status (no secrets, no internal error traces)
  app.get('/api/telemetry/status', (_req, res) => {
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    const services = getApiTelemetrySnapshot().map((s) => ({
      name: s.name,
      keyRequired: s.keyRequired,
      configured: s.configured,
      status: s.status,
      statusReason: s.statusReason,
      lastCheckedAt: s.lastCheckedAt,
    }));
    res.json({ services });
  });

  // Silent session status check for frontend boot (200 { authenticated: false } when anonymous)
  app.get('/api/auth/me', optionalFirebaseAuth, (req: AuthenticatedRequest, res) => {
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    const u = req.firebaseUser;
    if (!u || !u.emailVerified) {
      res.json({ authenticated: false, user: null, profile: null });
      return;
    }
    const profile = accounts.getByUid(u.uid) || (u.email ? accounts.getByEmail(u.email) : null);
    res.json({
      authenticated: true,
      user: u,
      profile,
    });
  });

  // Protected session verification endpoint (supports Bearer ID token OR signed HttpOnly session cookie)
  app.get('/api/auth/session', requireFirebaseAuth, (req: AuthenticatedRequest, res) => {
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    const u = req.firebaseUser!;
    const profile = accounts.getByUid(u.uid) || (u.email ? accounts.getByEmail(u.email) : null);
    res.json({
      authenticated: true,
      user: u,
      profile,
    });
  });

  // Exchange verified Firebase ID token for HttpOnly session cookie + deduplicated account sync
  app.post('/api/auth/session', requireFirebaseAuth, (req: AuthenticatedRequest, res) => {
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    const u = req.firebaseUser!;
    if (!u.email) {
      res.status(400).json({ error: 'Verified email address is required from provider.' });
      return;
    }

    const requestedLang: Language =
      req.body?.preferredLanguage === 'km' ? 'km' : 'en';
    const { account, created } = accounts.upsertVerifiedUser({
      uid: u.uid,
      email: u.email,
      displayName: u.name,
      photoUrl: u.picture,
      emailVerified: u.emailVerified,
      provider: u.provider ?? 'firebase',
      preferredLanguage: requestedLang,
    });

    const isAdmin =
      account.emailVerified && account.email.toLowerCase() === ADMIN_EMAIL.toLowerCase();
    const sessionToken = createSignedSessionToken({
      uid: account.uid,
      email: account.email,
      emailVerified: account.emailVerified,
      isAdmin,
      name: account.displayName,
      picture: account.photoUrl,
      provider: account.provider,
    });
    setSessionCookie(res, sessionToken);

    res.json({
      authenticated: true,
      created,
      user: {
        uid: account.uid,
        email: account.email,
        emailVerified: account.emailVerified,
        isAdmin,
        name: account.displayName,
        picture: account.photoUrl,
        provider: account.provider,
      },
      profile: account,
    });
  });

  // Logout endpoint (CSRF-protected when cookie is present, clears HttpOnly session cookie)
  app.post('/api/auth/logout', (req, res) => {
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    if (!isCsrfSafeMutation(req)) {
      res.status(403).json({ error: 'Cross-site logout blocked by CSRF protection.' });
      return;
    }
    clearSessionCookie(res);
    clearOAuthStateCookie(res);
    res.json({ authenticated: false, loggedOut: true });
  });

  // Protected user profile endpoint (identity comes exclusively from verified token/cookie, never req.body)
  app.get('/api/user/profile', requireFirebaseAuth, (req: AuthenticatedRequest, res) => {
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    const u = req.firebaseUser!;
    let profile = accounts.getByUid(u.uid) || (u.email ? accounts.getByEmail(u.email) : null);
    if (!profile && u.email && u.emailVerified) {
      profile = accounts.upsertVerifiedUser({
        uid: u.uid,
        email: u.email,
        displayName: u.name,
        photoUrl: u.picture,
        emailVerified: u.emailVerified,
        provider: u.provider ?? 'firebase',
      }).account;
    }
    if (!profile) {
      res.status(404).json({ error: 'User profile not found.' });
      return;
    }
    res.json({ profile });
  });

  app.patch('/api/user/profile', requireFirebaseAuth, (req: AuthenticatedRequest, res) => {
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    const u = req.firebaseUser!;
    const nextLang = req.body?.preferredLanguage;
    if (nextLang !== 'en' && nextLang !== 'km') {
      res.status(400).json({ error: 'preferredLanguage must be "en" or "km".' });
      return;
    }
    const existing = accounts.getByUid(u.uid) || (u.email ? accounts.getByEmail(u.email) : null);
    if (!existing) {
      res.status(404).json({ error: 'User profile not found.' });
      return;
    }
    if (existing.accountStatus === 'suspended') {
      res.status(403).json({ error: 'Suspended accounts cannot modify profile settings.' });
      return;
    }
    const updated = accounts.updateLanguage(existing.uid, nextLang);
    res.json({ profile: updated });
  });

  // Google OAuth 2.0 backend status & flow (used when GOOGLE_CLIENT_ID & GOOGLE_CLIENT_SECRET are configured)
  app.get('/api/auth/google/status', (req, res) => {
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    const cfg = getGoogleOAuthConfig();
    res.json({
      enabled: cfg.enabled,
      callbackUrl: resolveGoogleCallbackUrl(req),
    });
  });

  app.get('/api/auth/google/url', (req, res) => {
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    const cfg = getGoogleOAuthConfig();
    if (!cfg.enabled) {
      res.status(503).json({
        error: 'Google OAuth server credentials (GOOGLE_CLIENT_ID / GOOGLE_CLIENT_SECRET) are not configured.',
      });
      return;
    }
    const state = crypto.randomBytes(24).toString('base64url');
    const nonce = crypto.randomBytes(24).toString('base64url');
    const redirectTo = sanitizePostLoginRedirect(req.query.redirectTo);
    const mode = req.query.mode === 'popup' ? 'popup' : 'redirect';

    const signedCookie = signOAuthStateCookie({
      state,
      nonce,
      redirectTo,
      mode,
      iat: Date.now(),
    });
    setOAuthStateCookie(res, signedCookie);

    const callbackUrl = resolveGoogleCallbackUrl(req);
    const authUrl = buildGoogleAuthorizationUrl({
      clientId: cfg.clientId,
      redirectUri: callbackUrl,
      state,
      nonce,
    });
    res.json({ authUrl, callbackUrl });
  });

  app.get('/api/auth/google/callback', async (req, res) => {
    const cfg = getGoogleOAuthConfig();
    const oauthErr = typeof req.query.error === 'string' ? req.query.error : '';
    const code = typeof req.query.code === 'string' ? req.query.code : '';
    const returnedState = typeof req.query.state === 'string' ? req.query.state : '';

    clearOAuthStateCookie(res);

    const cookies = parseCookieHeader(req.headers.cookie);
    const rawStateCookie = cookies[OAUTH_STATE_COOKIE];
    let verifiedState: ReturnType<typeof verifyOAuthStateCookie>;
    try {
      if (!rawStateCookie) {
        throw new Error('Missing OAuth CSRF state cookie.');
      }
      verifiedState = verifyOAuthStateCookie(rawStateCookie);
      if (!returnedState || verifiedState.state !== returnedState) {
        throw new Error('Invalid OAuth state parameter.');
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'OAuth state verification failed.';
      res.status(400).json({ error: msg });
      return;
    }

    const safeTarget = sanitizePostLoginRedirect(verifiedState.redirectTo);

    if (oauthErr) {
      const reason =
        oauthErr === 'access_denied'
          ? 'Google sign-in was cancelled by the user.'
          : `Google authentication error: ${oauthErr}`;
      res.redirect(302, `${safeTarget}?auth_error=${encodeURIComponent(reason)}`);
      return;
    }

    if (!cfg.enabled) {
      res.status(503).json({ error: 'Google OAuth is not configured on the server.' });
      return;
    }

    if (!code) {
      res.status(400).json({ error: 'Missing authorization code from Google.' });
      return;
    }

    try {
      const identity = await exchangeCodeFn({
        code,
        clientId: cfg.clientId,
        clientSecret: cfg.clientSecret,
        redirectUri: resolveGoogleCallbackUrl(req),
        expectedNonce: verifiedState.nonce,
      });

      const uid = `google_${identity.sub}`;
      const { account } = accounts.upsertVerifiedUser({
        uid,
        email: identity.email,
        displayName: identity.name,
        photoUrl: identity.picture,
        emailVerified: identity.emailVerified,
        provider: 'google',
        googleSub: identity.sub,
      });

      const isAdmin = account.email.toLowerCase() === ADMIN_EMAIL.toLowerCase();
      const sessionToken = createSignedSessionToken({
        uid: account.uid,
        email: account.email,
        emailVerified: account.emailVerified,
        isAdmin,
        name: account.displayName,
        picture: account.photoUrl,
        provider: 'google',
      });
      setSessionCookie(res, sessionToken);
      res.redirect(302, safeTarget);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Google authentication failed.';
      res.redirect(302, `${safeTarget}?auth_error=${encodeURIComponent(msg)}`);
    }
  });

  // Protected administrator telemetry endpoint (requires verified Admin Firebase ID token or session)
  app.get('/api/admin/telemetry', requireFirebaseAdmin, (_req, res) => {
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.json({
      services: getApiTelemetrySnapshot(),
      telegramConfigured: Boolean(process.env.TELEGRAM_BOT_TOKEN?.trim()),
      geminiConfigured: Boolean(
        process.env.GEMINI_API_KEY?.trim() &&
          process.env.GEMINI_API_KEY !== 'MY_GEMINI_API_KEY'
      ),
    });
  });

  // Protected live connectivity probe endpoint (requires verified Admin Firebase ID token or session)
  app.post('/api/admin/telemetry/probe', requireFirebaseAdmin, async (_req, res) => {
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    const services = await probeAllExternalApis();
    res.json({ services });
  });

  app.post(
    '/api/scan/url',
    rateLimitMiddleware,
    optionalFirebaseAuth,
    async (req, res) => {
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      try {
        const url = typeof req.body?.url === 'string' ? req.body.url : '';
        if (!url.trim()) {
          res.status(400).json({ error: 'URL is required.' });
          return;
        }
        const report = await scanUrlTarget(url);
        res.json({ report });
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'URL scan failed.';
        res.status(400).json({ error: msg });
      }
    }
  );

  app.post(
    '/api/scan/message',
    rateLimitMiddleware,
    optionalFirebaseAuth,
    async (req, res) => {
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      try {
        const text = typeof req.body?.text === 'string' ? req.body.text : '';
        if (!text.trim()) {
          res.status(400).json({ error: 'Message text is required.' });
          return;
        }
        const report = await scanMessageTarget(text);
        res.json({ report });
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Message scan failed.';
        res.status(400).json({ error: msg });
      }
    }
  );

  app.post(
    '/api/scan/file',
    rateLimitMiddleware,
    optionalFirebaseAuth,
    upload.single('file'),
    async (req, res) => {
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      try {
        const modeRaw = typeof req.body?.mode === 'string' ? req.body.mode : 'document';
        const mode: 'document' | 'image' | 'qr' =
          modeRaw === 'image' || modeRaw === 'qr' ? modeRaw : 'document';
        const qrPayload =
          typeof req.body?.qrPayload === 'string' ? req.body.qrPayload : undefined;
        const file = req.file;

        if (!file && !(mode === 'qr' && qrPayload?.trim())) {
          res.status(400).json({ error: 'Please upload a valid file.' });
          return;
        }

        const explicitFilename =
          typeof req.body?.originalFilename === 'string' && req.body.originalFilename.trim()
            ? sanitizePreservedFilename(req.body.originalFilename)
            : null;
        const decodedMulterName = file?.originalname
          ? decodeMultipartFilename(file.originalname)
          : null;

        const preservedFilename =
          explicitFilename ||
          decodedMulterName ||
          (mode === 'qr' ? 'QR Payload' : 'uploaded_file');

        const report = await scanUploadedFileTarget(
          file?.buffer ?? Buffer.alloc(0),
          preservedFilename,
          mode,
          qrPayload
        );
        res.json({ report });
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'File scan failed.';
        res.status(400).json({ error: msg });
      }
    }
  );

  // Download formatted scan report preserving original UTF-8 / Khmer filename via RFC 5987
  app.post('/api/report/download', (req, res) => {
    try {
      const report = req.body?.report as unknown;
      const language: Language = req.body?.language === 'km' ? 'km' : 'en';
      if (!isValidScanReportPayload(report)) {
        res.status(400).json({ error: 'Valid scan report payload is required.' });
        return;
      }

      const rawTargetName =
        report.fileInfo?.originalFilename || report.target || report.scanId;
      const cleanBase = sanitizePreservedFilename(rawTargetName);
      const downloadFilename =
        language === 'km'
          ? `របាយការណ៍ស្កេន - ${cleanBase}.txt`
          : `Scan-Report - ${cleanBase}.txt`;

      const textBody = formatTextReport(report, language);
      res.setHeader('Content-Type', 'text/plain; charset=utf-8');
      res.setHeader(
        'Content-Disposition',
        buildContentDispositionHeader(downloadFilename, 'attachment')
      );
      res.send(Buffer.from(textBody, 'utf8'));
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Failed generating report download.';
      res.status(400).json({ error: msg });
    }
  });

  // Telegram Webhook endpoint (verifies bot token configuration and optional webhook secret)
  app.post('/api/telegram/webhook', async (req, res) => {
    const botToken = process.env.TELEGRAM_BOT_TOKEN?.trim();
    if (!botToken) {
      res.status(503).json({ ok: false, error: 'Telegram Bot API is not configured.' });
      return;
    }
    const configuredSecret = process.env.TELEGRAM_WEBHOOK_SECRET?.trim();
    if (configuredSecret) {
      const incomingSecret = req.get('x-telegram-bot-api-secret-token');
      if (incomingSecret !== configuredSecret) {
        res.status(401).json({ ok: false, error: 'Invalid Telegram webhook secret.' });
        return;
      }
    }
    try {
      await handleTelegramUpdate(req.body as Record<string, unknown>);
      res.json({ ok: true });
    } catch (err) {
      console.error('Telegram webhook error:', err);
      res.status(200).json({ ok: false });
    }
  });

  // Error handler for Multer & JSON parse errors
  app.use((err: unknown, _req: Request, res: Response, next: NextFunction) => {
    if (err instanceof multer.MulterError) {
      res.status(400).json({ error: `Upload error: ${err.message}` });
      return;
    }
    if (err instanceof SyntaxError && 'body' in err) {
      res.status(400).json({ error: 'Malformed JSON request body.' });
      return;
    }
    next(err);
  });

  return app;
}

async function startServer() {
  const app = createApp();

  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  process.on('unhandledRejection', (reason) => {
    console.error('Unhandled Promise Rejection:', reason instanceof Error ? reason.message : reason);
  });

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Ching Jang Detection server running on http://0.0.0.0:${PORT}`);
    startTelegramPollingIfConfigured();
    // Run non-blocking initial live connectivity probe so API statuses reflect reality
    void probeAllExternalApis();
  });
}

const isEntryModule =
  Boolean(process.argv[1]) &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isEntryModule && !process.env.NODE_TEST_CONTEXT) {
  void startServer();
}
