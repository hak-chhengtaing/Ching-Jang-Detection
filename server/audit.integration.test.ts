import test from 'node:test';
import assert from 'node:assert/strict';
import { verifyFirebaseIdToken } from './firebaseAuthVerify';
import {
  getApiTelemetrySnapshot,
  queryPhishTank,
  runThreatIntelligenceChecks,
} from './threatIntelService';
import { scanUploadedFileTarget, scanUrlTarget } from './scannerOrchestrator';

test('Firebase token verifier rejects empty and forged JWT tokens', async () => {
  await assert.rejects(() => verifyFirebaseIdToken(''), /Malformed Bearer token/);
  await assert.rejects(() => verifyFirebaseIdToken('not.a.jwt'), /Malformed|Unsupported|Invalid/);

  // Craft unsigned forged RS256-header JWT claiming admin email
  const header = Buffer.from(JSON.stringify({ alg: 'RS256', kid: 'fake-kid' })).toString('base64url');
  const payload = Buffer.from(
    JSON.stringify({
      aud: 'gen-lang-client-0671511416',
      iss: 'https://securetoken.google.com/gen-lang-client-0671511416',
      sub: 'forged_uid',
      email: 'lyychhengtaing@gmail.com',
      email_verified: true,
      iat: Math.floor(Date.now() / 1000) - 10,
      exp: Math.floor(Date.now() / 1000) + 3600,
    })
  ).toString('base64url');
  const forgedJwt = `${header}.${payload}.ZmFrZS1zaWduYXR1cmU`;

  await assert.rejects(() => verifyFirebaseIdToken(forgedJwt));
});

test('Missing-key threat intelligence services honestly report Unavailable without fabricating clean verdicts', async () => {
  const prevVt = process.env.VIRUSTOTAL_API_KEY;
  const prevGsb = process.env.GOOGLE_SAFE_BROWSING_API_KEY;
  const prevUh = process.env.URLHAUS_AUTH_KEY;

  delete process.env.VIRUSTOTAL_API_KEY;
  delete process.env.GOOGLE_SAFE_BROWSING_API_KEY;
  delete process.env.URLHAUS_AUTH_KEY;

  try {
    const results = await runThreatIntelligenceChecks('https://example.com/');
    const vt = results.find((r) => r.source === 'VirusTotal');
    const gsb = results.find((r) => r.source === 'GoogleSafeBrowsing');
    const uh = results.find((r) => r.source === 'URLhaus');

    assert.equal(vt?.verdict, 'unavailable');
    assert.equal(gsb?.verdict, 'unavailable');
    assert.equal(uh?.verdict, 'unavailable');

    const snapshot = getApiTelemetrySnapshot();
    const vtSnap = snapshot.find((s) => s.name === 'VirusTotal');
    const gsbSnap = snapshot.find((s) => s.name === 'Google Safe Browsing');
    const uhSnap = snapshot.find((s) => s.name === 'URLhaus');
    assert.equal(vtSnap?.status, 'Unavailable');
    assert.equal(gsbSnap?.status, 'Unavailable');
    assert.equal(uhSnap?.status, 'Unavailable');
  } finally {
    if (prevVt !== undefined) process.env.VIRUSTOTAL_API_KEY = prevVt;
    if (prevGsb !== undefined) process.env.GOOGLE_SAFE_BROWSING_API_KEY = prevGsb;
    if (prevUh !== undefined) process.env.URLHAUS_AUTH_KEY = prevUh;
  }
});

test('PhishTank runs without PHISHTANK_API_KEY (omitting fake app_key) and shows PhishTank unavailable on rate limits/errors', async () => {
  const prevKey = process.env.PHISHTANK_API_KEY;
  const origFetch = globalThis.fetch;

  try {
    // 1. Empty key or placeholder key must omit app_key completely
    process.env.PHISHTANK_API_KEY = '';
    let seenBody = '';
    globalThis.fetch = (async (_input: RequestInfo | URL, init?: RequestInit) => {
      seenBody = String(init?.body ?? '');
      return new Response(
        JSON.stringify({ meta: { status: 'success' }, results: { in_database: false } }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }) as typeof fetch;

    const okRes = await queryPhishTank('https://example.com/');
    assert.equal(okRes.verdict, 'clean');
    assert.equal(seenBody.includes('app_key='), false);

    process.env.PHISHTANK_API_KEY = 'MY_PHISHTANK_API_KEY';
    await queryPhishTank('https://example.com/');
    assert.equal(seenBody.includes('app_key='), false);

    // 2. HTTP 429 rate limit -> reports PhishTank unavailable cleanly without crashing
    globalThis.fetch = (async () =>
      new Response('Too Many Requests', { status: 429 })) as typeof fetch;
    const rateRes = await queryPhishTank('https://example.com/');
    assert.equal(rateRes.verdict, 'unavailable');
    assert.match(rateRes.details, /^PhishTank unavailable/i);
    assert.equal(
      getApiTelemetrySnapshot().find((s) => s.name === 'PhishTank')?.status,
      'Unavailable'
    );

    // 3. HTML error response / 503 -> reports PhishTank unavailable cleanly without JSON crash
    globalThis.fetch = (async () =>
      new Response('<html><body>Service Unavailable</body></html>', { status: 503 })) as typeof fetch;
    const errRes = await queryPhishTank('https://example.com/');
    assert.equal(errRes.verdict, 'unavailable');
    assert.match(errRes.details, /^PhishTank unavailable/i);

    // 4. Malformed 200 HTML response -> reports PhishTank unavailable cleanly
    globalThis.fetch = (async () =>
      new Response('<html>Maintenance</html>', { status: 200 })) as typeof fetch;
    const htmlRes = await queryPhishTank('https://example.com/');
    assert.equal(htmlRes.verdict, 'unavailable');
    assert.match(htmlRes.details, /^PhishTank unavailable/i);

    // 5. Network failure -> other scanning services still return a complete ScanReport
    globalThis.fetch = (async (input: RequestInfo | URL) => {
      const target = String(input);
      if (target.includes('phishtank.com')) {
        throw new Error('connect ETIMEDOUT');
      }
      return origFetch(input);
    }) as typeof fetch;

    const report = await scanUrlTarget('http://paypa1-secure-verify.tk/login?otp=1');
    assert.ok(report.scanId.startsWith('SG_'));
    assert.ok(report.riskScore >= 40);
    const pt = report.threatIntel.find((t) => t.source === 'PhishTank');
    assert.equal(pt?.verdict, 'unavailable');
    assert.match(pt?.details || '', /^PhishTank unavailable/i);
  } finally {
    globalThis.fetch = origFetch;
    if (prevKey === undefined) {
      delete process.env.PHISHTANK_API_KEY;
    } else {
      process.env.PHISHTANK_API_KEY = prevKey;
    }
  }
});

test('QR scan on blank PNG returns INCONCLUSIVE rather than false clean NO_THREAT_DETECTED', async () => {
  // Valid 1x1 transparent PNG
  const blankPng = Buffer.from(
    'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII=',
    'base64'
  );

  const report = await scanUploadedFileTarget(blankPng, 'រូបភាពទទេ.png', 'qr');
  assert.equal(report.fileInfo?.originalFilename, 'រូបភាពទទេ.png');
  assert.equal(report.detectionStatus, 'INCONCLUSIVE');
  assert.equal(report.riskLevel, 'INCONCLUSIVE');
  assert.equal(report.documentDeleted, true);
});
