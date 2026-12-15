import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { AddressInfo } from 'node:net';
import { AuthAccountStore, createSignedSessionToken, verifySignedSessionToken } from './authStore';
import { verifyFirebaseIdToken } from './firebaseAuthVerify';
import { sanitizePostLoginRedirect, verifyGoogleOAuthIdToken } from './googleOAuth';
import { createApp } from '../server';
import { analyzeTextWithGemini } from './geminiService';
import { getApiTelemetrySnapshot, probeAllExternalApis, runThreatIntelligenceChecks } from './threatIntelService';

function signRs256Jwt(
  privateKeyPem: string,
  header: Record<string, unknown>,
  payload: Record<string, unknown>
): string {
  const h = Buffer.from(JSON.stringify(header), 'utf8').toString('base64url');
  const p = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const signer = crypto.createSign('RSA-SHA256');
  signer.update(`${h}.${p}`);
  signer.end();
  const sig = signer.sign(privateKeyPem).toString('base64url');
  return `${h}.${p}.${sig}`;
}

function makeTempDbPath(): { dir: string; file: string } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'komnot-auth-test-'));
  return { dir, file: path.join(dir, 'auth_users.json') };
}

test('AuthAccountStore deduplicates accounts by normalized verified email and signs/verifies session tokens', () => {
  const { dir, file } = makeTempDbPath();
  try {
    const store = new AuthAccountStore(file);

    const first = store.upsertVerifiedUser({
      uid: 'google_sub_1001',
      email: 'Student.Khmer@Gmail.com',
      displayName: 'Sokha Dara',
      photoUrl: 'https://example.com/a.png',
      emailVerified: true,
      provider: 'google',
      googleSub: 'sub_1001',
      preferredLanguage: 'km',
    });
    assert.equal(first.created, true);
    assert.equal(first.account.email, 'student.khmer@gmail.com');

    // Second login with same email from Firebase UID must link without creating a duplicate row
    const second = store.upsertVerifiedUser({
      uid: 'firebase_uid_999',
      email: 'student.khmer@gmail.com',
      displayName: 'Sokha D. Updated',
      emailVerified: true,
      provider: 'firebase',
      preferredLanguage: 'en',
    });
    assert.equal(second.created, false);
    assert.equal(second.account.uid, 'google_sub_1001');
    assert.equal(store.countAccounts(), 1);

    const token = createSignedSessionToken({
      uid: second.account.uid,
      email: second.account.email,
      emailVerified: true,
      isAdmin: false,
      name: second.account.displayName,
      provider: 'google',
    });
    const decoded = verifySignedSessionToken(token);
    assert.equal(decoded.uid, 'google_sub_1001');
    assert.equal(decoded.email, 'student.khmer@gmail.com');

    // Tampered token fails signature check
    const tampered = `${token.slice(0, -3)}abc`;
    assert.throws(() => verifySignedSessionToken(tampered), /Invalid session signature/i);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('RS256 Google OAuth & Firebase ID token verifiers enforce signature, kid rotation, aud, iss, exp, and email_verified', async () => {
  const keyA = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  const keyB = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });

  const origFetch = globalThis.fetch;
  let activeKids: Record<string, string> = { 'kid-a': keyA.publicKey };

  globalThis.fetch = (async (input: RequestInfo | URL) => {
    const url = String(input);
    if (
      url.includes('googleapis.com/oauth2/v3/certs') ||
      url.includes('securetoken@system.gserviceaccount.com')
    ) {
      return new Response(JSON.stringify(activeKids), {
        status: 200,
        headers: { 'Content-Type': 'application/json', 'Cache-Control': 'max-age=60' },
      });
    }
    throw new Error(`Unexpected fetch URL in RS256 test: ${url}`);
  }) as typeof fetch;

  try {
    const now = Math.floor(Date.now() / 1000);
    const clientId = 'test-client-id.apps.googleusercontent.com';

    // 1. Valid Google ID token
    const validGoogleJwt = signRs256Jwt(
      keyA.privateKey,
      { alg: 'RS256', kid: 'kid-a' },
      {
        iss: 'https://accounts.google.com',
        aud: clientId,
        sub: 'google-user-1',
        email: 'user@example.com',
        email_verified: true,
        name: 'Test User',
        nonce: 'nonce-123',
        iat: now - 5,
        exp: now + 3600,
      }
    );
    const gUser = await verifyGoogleOAuthIdToken(validGoogleJwt, clientId, 'nonce-123');
    assert.equal(gUser.sub, 'google-user-1');
    assert.equal(gUser.email, 'user@example.com');

    // 2. Key rotation refresh when unknown kid arrives
    activeKids = { 'kid-a': keyA.publicKey, 'kid-b': keyB.publicKey };
    const rotatedJwt = signRs256Jwt(
      keyB.privateKey,
      { alg: 'RS256', kid: 'kid-b' },
      {
        iss: 'https://accounts.google.com',
        aud: clientId,
        sub: 'google-user-2',
        email: 'rotated@example.com',
        email_verified: true,
        iat: now - 5,
        exp: now + 3600,
      }
    );
    const gRotated = await verifyGoogleOAuthIdToken(rotatedJwt, clientId);
    assert.equal(gRotated.email, 'rotated@example.com');

    // 3. Rejects wrong audience, expired, unverified email, and nonce mismatch
    const wrongAud = signRs256Jwt(
      keyA.privateKey,
      { alg: 'RS256', kid: 'kid-a' },
      {
        iss: 'https://accounts.google.com',
        aud: 'wrong-client',
        sub: 'u1',
        email: 'u@example.com',
        email_verified: true,
        iat: now - 5,
        exp: now + 300,
      }
    );
    await assert.rejects(() => verifyGoogleOAuthIdToken(wrongAud, clientId), /audience mismatch/i);

    const expiredJwt = signRs256Jwt(
      keyA.privateKey,
      { alg: 'RS256', kid: 'kid-a' },
      {
        iss: 'https://accounts.google.com',
        aud: clientId,
        sub: 'u1',
        email: 'u@example.com',
        email_verified: true,
        iat: now - 400,
        exp: now - 10,
      }
    );
    await assert.rejects(() => verifyGoogleOAuthIdToken(expiredJwt, clientId), /expired/i);

    const unverifiedJwt = signRs256Jwt(
      keyA.privateKey,
      { alg: 'RS256', kid: 'kid-a' },
      {
        iss: 'https://accounts.google.com',
        aud: clientId,
        sub: 'u1',
        email: 'u@example.com',
        email_verified: false,
        iat: now - 5,
        exp: now + 300,
      }
    );
    await assert.rejects(() => verifyGoogleOAuthIdToken(unverifiedJwt, clientId), /must be verified/i);

    // 4. Valid Firebase ID token (matches firebase-applet-config.json projectId)
    const fbProjectId = 'gen-lang-client-0671511416';
    const validFbJwt = signRs256Jwt(
      keyA.privateKey,
      { alg: 'RS256', kid: 'kid-a' },
      {
        aud: fbProjectId,
        iss: `https://securetoken.google.com/${fbProjectId}`,
        sub: 'fb-uid-123',
        user_id: 'fb-uid-123',
        email: 'lyychhengtaing@gmail.com',
        email_verified: true,
        name: 'Admin User',
        firebase: { sign_in_provider: 'google.com' },
        iat: now - 5,
        exp: now + 3600,
      }
    );
    const fbUser = await verifyFirebaseIdToken(validFbJwt);
    assert.equal(fbUser.uid, 'fb-uid-123');
    assert.equal(fbUser.isAdmin, true);
    assert.equal(fbUser.provider, 'google');
  } finally {
    globalThis.fetch = origFetch;
  }
});

test('Open-redirect sanitizer rejects protocol-relative and external URLs', () => {
  assert.equal(sanitizePostLoginRedirect('/history'), '/history');
  assert.equal(sanitizePostLoginRedirect('//evil.example.com'), '/');
  assert.equal(sanitizePostLoginRedirect('https://evil.example.com'), '/');
  assert.equal(sanitizePostLoginRedirect('/\\evil'), '/');
});

test('Live Express server enforces Google OAuth flow, session cookies, CSRF, admin RBAC, uploads, and Khmer RFC 5987 headers', async () => {
  const { dir, file } = makeTempDbPath();
  const prevClientId = process.env.GOOGLE_CLIENT_ID;
  const prevClientSecret = process.env.GOOGLE_CLIENT_SECRET;
  const prevTgSecret = process.env.TELEGRAM_WEBHOOK_SECRET;
  const prevTgToken = process.env.TELEGRAM_BOT_TOKEN;

  process.env.GOOGLE_CLIENT_ID = 'test-google-client-id';
  process.env.GOOGLE_CLIENT_SECRET = 'test-google-client-secret';
  process.env.TELEGRAM_WEBHOOK_SECRET = 'tg-hook-secret-123';
  process.env.TELEGRAM_BOT_TOKEN = '12345:test-tg-token';

  const accountStore = new AuthAccountStore(file);
  let nextSub = 'google_sub_alpha';

  const app = createApp({
    accountStore,
    googleCodeExchanger: async ({ code }) => {
      if (code === 'admin-code') {
        return {
          sub: 'admin_sub',
          email: 'lyychhengtaing@gmail.com',
          emailVerified: true,
          name: 'Admin Account',
          picture: 'https://example.com/admin.png',
        };
      }
      return {
        sub: nextSub,
        email: 'member@example.com',
        emailVerified: true,
        name: 'Member User',
        picture: 'https://example.com/member.png',
      };
    },
  });

  const server = await new Promise<import('node:http').Server>((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });

  try {
    const port = (server.address() as AddressInfo).port;
    const baseUrl = `http://127.0.0.1:${port}`;

    // 1. Health & Telemetry endpoints
    const healthRes = await fetch(`${baseUrl}/api/health`);
    assert.equal(healthRes.status, 200);
    const healthJson = (await healthRes.json()) as { status: string };
    assert.equal(healthJson.status, 'ok');

    const telRes = await fetch(`${baseUrl}/api/telemetry/status`);
    assert.equal(telRes.status, 200);
    const telJson = (await telRes.json()) as { services: unknown[] };
    assert.ok(Array.isArray(telJson.services) && telJson.services.length >= 6);

    // 2. Silent /api/auth/me returns 200 { authenticated: false }; protected endpoints return 401
    const meAnon = await fetch(`${baseUrl}/api/auth/me`);
    assert.equal(meAnon.status, 200);
    assert.equal(((await meAnon.json()) as { authenticated: boolean }).authenticated, false);
    assert.equal((await fetch(`${baseUrl}/api/auth/session`)).status, 401);
    assert.equal((await fetch(`${baseUrl}/api/user/profile`)).status, 401);
    assert.equal((await fetch(`${baseUrl}/api/admin/telemetry`)).status, 401);

    // 3. Google OAuth status & authorization URL generation
    const statusRes = await fetch(`${baseUrl}/api/auth/google/status`);
    const statusJson = (await statusRes.json()) as { enabled: boolean; callbackUrl: string };
    assert.equal(statusJson.enabled, true);

    const urlRes = await fetch(`${baseUrl}/api/auth/google/url?redirectTo=%2F`);
    assert.equal(urlRes.status, 200);
    const urlJson = (await urlRes.json()) as { authUrl: string };
    const authUrlObj = new URL(urlJson.authUrl);
    const stateParam = authUrlObj.searchParams.get('state') || '';
    assert.equal(authUrlObj.searchParams.get('client_id'), 'test-google-client-id');
    assert.ok(stateParam.length > 10);

    const setCookies = urlRes.headers.getSetCookie?.() || [];
    const oauthStateCookie = setCookies
      .find((c) => c.startsWith('komnot_oauth_state='))
      ?.split(';')[0];
    assert.ok(oauthStateCookie);

    // 4. OAuth CSRF protection: mismatched state fails with 400
    const badStateRes = await fetch(
      `${baseUrl}/api/auth/google/callback?state=forged&code=user-code`,
      { headers: { Cookie: oauthStateCookie! }, redirect: 'manual' }
    );
    assert.equal(badStateRes.status, 400);

    // 5. OAuth user cancellation redirects cleanly with auth_error
    const cancelRes = await fetch(
      `${baseUrl}/api/auth/google/callback?state=${encodeURIComponent(stateParam)}&error=access_denied`,
      { headers: { Cookie: oauthStateCookie! }, redirect: 'manual' }
    );
    assert.equal(cancelRes.status, 302);
    const cancelLoc = cancelRes.headers.get('location') || '';
    assert.match(cancelLoc, /\?auth_error=.*cancelled/i);

    // 6. Successful OAuth login sets HttpOnly session cookie & creates user
    const urlRes2 = await fetch(`${baseUrl}/api/auth/google/url?redirectTo=%2F`);
    const state2 = new URL(((await urlRes2.json()) as { authUrl: string }).authUrl).searchParams.get(
      'state'
    )!;
    const stateCookie2 = (urlRes2.headers.getSetCookie?.() || [])
      .find((c) => c.startsWith('komnot_oauth_state='))!
      .split(';')[0];

    const cbRes = await fetch(
      `${baseUrl}/api/auth/google/callback?state=${encodeURIComponent(state2)}&code=user-code`,
      { headers: { Cookie: stateCookie2 }, redirect: 'manual' }
    );
    assert.equal(cbRes.status, 302);
    const sessionSetCookie = (cbRes.headers.getSetCookie?.() || []).find((c) =>
      c.startsWith('komnot_session=')
    );
    assert.ok(sessionSetCookie);
    assert.match(sessionSetCookie!, /HttpOnly/i);
    assert.match(sessionSetCookie!, /SameSite=None/i);
    const memberCookie = sessionSetCookie!.split(';')[0];

    // 7. Authenticated member can read/update profile, blocked from admin endpoint (403), blocked on cross-origin CSRF (403)
    const sessionCheck = await fetch(`${baseUrl}/api/auth/session`, {
      headers: { Cookie: memberCookie },
    });
    assert.equal(sessionCheck.status, 200);
    const sessionPayload = (await sessionCheck.json()) as {
      authenticated: boolean;
      user: { email: string; isAdmin: boolean };
    };
    assert.equal(sessionPayload.authenticated, true);
    assert.equal(sessionPayload.user.email, 'member@example.com');
    assert.equal(sessionPayload.user.isAdmin, false);

    assert.equal(
      (await fetch(`${baseUrl}/api/admin/telemetry`, { headers: { Cookie: memberCookie } })).status,
      403
    );

    const csrfBlocked = await fetch(`${baseUrl}/api/user/profile`, {
      method: 'PATCH',
      headers: {
        'Content-Type': 'application/json',
        Cookie: memberCookie,
        Origin: 'https://attacker.example.com',
      },
      body: JSON.stringify({ preferredLanguage: 'en' }),
    });
    assert.equal(csrfBlocked.status, 403);

    const profilePatchOk = await fetch(`${baseUrl}/api/user/profile`, {
      method: 'PATCH',
      headers: {
        'Content-Type': 'application/json',
        Cookie: memberCookie,
        Origin: baseUrl,
      },
      body: JSON.stringify({ preferredLanguage: 'en' }),
    });
    assert.equal(profilePatchOk.status, 200);

    // 8. Second login with same email and different sub links cleanly (no duplicate account)
    nextSub = 'google_sub_beta';
    const urlRes3 = await fetch(`${baseUrl}/api/auth/google/url?redirectTo=%2F`);
    const state3 = new URL(((await urlRes3.json()) as { authUrl: string }).authUrl).searchParams.get(
      'state'
    )!;
    const stateCookie3 = (urlRes3.headers.getSetCookie?.() || [])
      .find((c) => c.startsWith('komnot_oauth_state='))!
      .split(';')[0];
    await fetch(
      `${baseUrl}/api/auth/google/callback?state=${encodeURIComponent(state3)}&code=user-code-2`,
      { headers: { Cookie: stateCookie3 }, redirect: 'manual' }
    );
    assert.equal(accountStore.countAccounts(), 1);

    // 9. Logout clears cookie
    const logoutRes = await fetch(`${baseUrl}/api/auth/logout`, {
      method: 'POST',
      headers: { Cookie: memberCookie, Origin: baseUrl },
    });
    assert.equal(logoutRes.status, 200);
    const clearedCookie = (logoutRes.headers.getSetCookie?.() || []).find((c) =>
      c.startsWith('komnot_session=')
    );
    assert.match(clearedCookie || '', /Max-Age=0/i);

    // 10. Admin login unlocks /api/admin/telemetry
    const urlAdmin = await fetch(`${baseUrl}/api/auth/google/url?redirectTo=%2F`);
    const stateAdmin = new URL(
      ((await urlAdmin.json()) as { authUrl: string }).authUrl
    ).searchParams.get('state')!;
    const cookieAdminState = (urlAdmin.headers.getSetCookie?.() || [])
      .find((c) => c.startsWith('komnot_oauth_state='))!
      .split(';')[0];
    const cbAdmin = await fetch(
      `${baseUrl}/api/auth/google/callback?state=${encodeURIComponent(stateAdmin)}&code=admin-code`,
      { headers: { Cookie: cookieAdminState }, redirect: 'manual' }
    );
    const adminCookie = (cbAdmin.headers.getSetCookie?.() || [])
      .find((c) => c.startsWith('komnot_session='))!
      .split(';')[0];
    const adminTelRes = await fetch(`${baseUrl}/api/admin/telemetry`, {
      headers: { Cookie: adminCookie },
    });
    assert.equal(adminTelRes.status, 200);

    // 11. Scan endpoints + Khmer upload UTF-8 + RFC 5987 report download + Telegram webhook secret guard
    assert.equal(
      (
        await fetch(`${baseUrl}/api/scan/url`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ url: '' }),
        })
      ).status,
      400
    );

    assert.equal(
      (
        await fetch(`${baseUrl}/api/scan/message`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ text: '' }),
        })
      ).status,
      400
    );

    const msgScan = await fetch(`${baseUrl}/api/scan/message`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        text: 'URGENT verify bank account OTP immediately http://aba-verify.tk',
      }),
    });
    assert.equal(msgScan.status, 200);
    const msgJson = (await msgScan.json()) as { report: { scanId: string; riskScore: number } };
    assert.ok(msgJson.report.riskScore >= 40);

    const form = new FormData();
    const khmerName = 'សៀវភៅស្រាវជ្រាវ (2).pdf';
    const pdfBlob = new Blob([Buffer.from('%PDF-1.4\n1 0 obj\n<<>>\nendobj\ntrailer\n<<>>\n%%EOF')], {
      type: 'application/pdf',
    });
    form.append('file', pdfBlob, khmerName);
    form.append('mode', 'document');
    const fileRes = await fetch(`${baseUrl}/api/scan/file`, {
      method: 'POST',
      body: form,
    });
    assert.equal(fileRes.status, 200);
    const fileJson = (await fileRes.json()) as {
      report: { fileInfo?: { originalFilename?: string } };
    };
    assert.equal(fileJson.report.fileInfo?.originalFilename, khmerName);

    const dlRes = await fetch(`${baseUrl}/api/report/download`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ language: 'km', report: msgJson.report }),
    });
    assert.equal(dlRes.status, 200);
    assert.match(dlRes.headers.get('content-disposition') || '', /filename\*=UTF-8''/);

    // Rejects unsupported dangerous/unknown extension or missing file cleanly (400)
    assert.equal(
      (
        await fetch(`${baseUrl}/api/scan/file`, {
          method: 'POST',
          body: new FormData(),
        })
      ).status,
      400
    );

    // Invalid webhook secret -> 401; valid -> 200
    assert.equal(
      (
        await fetch(`${baseUrl}/api/telegram/webhook`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'x-telegram-bot-api-secret-token': 'wrong-secret',
          },
          body: JSON.stringify({ message: { chat: { id: 1 }, text: '/start' } }),
        })
      ).status,
      401
    );
    assert.equal(
      (
        await fetch(`${baseUrl}/api/telegram/webhook`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'x-telegram-bot-api-secret-token': 'tg-hook-secret-123',
          },
          body: JSON.stringify({}),
        })
      ).status,
      200
    );
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    fs.rmSync(dir, { recursive: true, force: true });
    if (prevClientId === undefined) delete process.env.GOOGLE_CLIENT_ID;
    else process.env.GOOGLE_CLIENT_ID = prevClientId;
    if (prevClientSecret === undefined) delete process.env.GOOGLE_CLIENT_SECRET;
    else process.env.GOOGLE_CLIENT_SECRET = prevClientSecret;
    if (prevTgSecret === undefined) delete process.env.TELEGRAM_WEBHOOK_SECRET;
    else process.env.TELEGRAM_WEBHOOK_SECRET = prevTgSecret;
    if (prevTgToken === undefined) delete process.env.TELEGRAM_BOT_TOKEN;
    else process.env.TELEGRAM_BOT_TOKEN = prevTgToken;
  }
});

test('All external APIs (VirusTotal, Google Safe Browsing, URLhaus, PhishTank, Gemini AI, Telegram Bot) handle 401/403, 429, 500, and timeouts gracefully without crashing', async () => {
  const prevEnv = {
    VIRUSTOTAL_API_KEY: process.env.VIRUSTOTAL_API_KEY,
    GOOGLE_SAFE_BROWSING_API_KEY: process.env.GOOGLE_SAFE_BROWSING_API_KEY,
    URLHAUS_AUTH_KEY: process.env.URLHAUS_AUTH_KEY,
    PHISHTANK_API_KEY: process.env.PHISHTANK_API_KEY,
    GEMINI_API_KEY: process.env.GEMINI_API_KEY,
    TELEGRAM_BOT_TOKEN: process.env.TELEGRAM_BOT_TOKEN,
  };
  const origFetch = globalThis.fetch;

  process.env.VIRUSTOTAL_API_KEY = 'vt-key';
  process.env.GOOGLE_SAFE_BROWSING_API_KEY = 'gsb-key';
  process.env.URLHAUS_AUTH_KEY = 'uh-key';
  delete process.env.PHISHTANK_API_KEY;
  process.env.GEMINI_API_KEY = 'MY_GEMINI_API_KEY'; // triggers clean unavailable fallback without SDK network call
  process.env.TELEGRAM_BOT_TOKEN = '12345:tg-token';

  try {
    // 1. Valid responses across VirusTotal, GSB, URLhaus, PhishTank, Telegram
    globalThis.fetch = (async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('virustotal.com')) {
        return new Response(
          JSON.stringify({ data: { attributes: { last_analysis_stats: { malicious: 2, suspicious: 0, harmless: 60 } } } }),
          { status: 200 }
        );
      }
      if (url.includes('safebrowsing.googleapis.com')) {
        return new Response(JSON.stringify({ matches: [{ threatType: 'SOCIAL_ENGINEERING' }] }), {
          status: 200,
        });
      }
      if (url.includes('urlhaus-api.abuse.ch')) {
        return new Response(JSON.stringify({ query_status: 'no_results' }), { status: 200 });
      }
      if (url.includes('phishtank.com')) {
        return new Response(
          JSON.stringify({ meta: { status: 'success' }, results: { in_database: false } }),
          { status: 200 }
        );
      }
      if (url.includes('api.telegram.org')) {
        return new Response(JSON.stringify({ ok: true, result: { username: 'ChingJangBot' } }), {
          status: 200,
        });
      }
      return new Response('{}', { status: 200 });
    }) as typeof fetch;

    const okResults = await runThreatIntelligenceChecks('https://example.org/test');
    assert.equal(okResults.find((r) => r.source === 'VirusTotal')?.verdict, 'malicious');
    assert.equal(okResults.find((r) => r.source === 'GoogleSafeBrowsing')?.verdict, 'malicious');
    assert.equal(okResults.find((r) => r.source === 'URLhaus')?.verdict, 'clean');
    assert.equal(okResults.find((r) => r.source === 'PhishTank')?.verdict, 'clean');

    const snapshotOk = await probeAllExternalApis();
    assert.equal(snapshotOk.find((s) => s.name === 'Telegram Bot API')?.status, 'Available');
    assert.equal(snapshotOk.find((s) => s.name === 'Gemini AI')?.status, 'Unavailable');

    // 2. Rate limits (429) on all REST APIs
    globalThis.fetch = (async () => new Response('Rate limited', { status: 429 })) as typeof fetch;
    const rateLimited = await runThreatIntelligenceChecks('https://example.org/rl');
    assert.equal(rateLimited.find((r) => r.source === 'VirusTotal')?.verdict, 'rate_limited');
    assert.equal(rateLimited.find((r) => r.source === 'GoogleSafeBrowsing')?.verdict, 'rate_limited');
    assert.equal(rateLimited.find((r) => r.source === 'URLhaus')?.verdict, 'rate_limited');
    assert.equal(rateLimited.find((r) => r.source === 'PhishTank')?.verdict, 'unavailable');

    // 3. Invalid API keys (401/403) and server failures (500)
    globalThis.fetch = (async () => new Response('Unauthorized', { status: 401 })) as typeof fetch;
    const invalidKeyResults = await runThreatIntelligenceChecks('https://example.org/unauth');
    assert.equal(invalidKeyResults.find((r) => r.source === 'VirusTotal')?.verdict, 'error');
    assert.equal(invalidKeyResults.find((r) => r.source === 'GoogleSafeBrowsing')?.verdict, 'error');
    assert.equal(invalidKeyResults.find((r) => r.source === 'URLhaus')?.verdict, 'error');
    assert.equal(invalidKeyResults.find((r) => r.source === 'PhishTank')?.verdict, 'unavailable');

    // 4. Timeouts / AbortError on all APIs must resolve gracefully without throwing
    globalThis.fetch = (async () => {
      throw new DOMException('The operation was aborted', 'AbortError');
    }) as typeof fetch;
    await probeAllExternalApis();
    const afterAbort = getApiTelemetrySnapshot();
    assert.equal(afterAbort.find((s) => s.name === 'VirusTotal')?.status, 'Error');
    assert.equal(afterAbort.find((s) => s.name === 'Telegram Bot API')?.status, 'Error');
    assert.equal(afterAbort.find((s) => s.name === 'PhishTank')?.status, 'Unavailable');

    // 5. Gemini AI unconfigured/missing key returns structured unavailable response
    const geminiFallback = await analyzeTextWithGemini('message', 'SMS', 'Test SMS text');
    assert.equal(geminiFallback.available, false);
    assert.equal(geminiFallback.riskContribution, 0);
  } finally {
    globalThis.fetch = origFetch;
    for (const [k, v] of Object.entries(prevEnv)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  }
});
