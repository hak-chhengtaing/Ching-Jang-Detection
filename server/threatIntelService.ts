import { GoogleGenAI, ThinkingLevel } from '@google/genai';
import type {
  ApiAvailabilityStatus,
  ApiServiceTelemetry,
  ThreatIntelResult,
  ThreatIntelSourceName,
} from '../src/shared/types';

const TIMEOUT_MS = 5500;

interface InternalTelemetry {
  name: string;
  keyRequired: boolean;
  configuredFn: () => boolean;
  missingKeyHint: string;
  status: ApiAvailabilityStatus;
  statusReason: string;
  totalRequests: number;
  successCount: number;
  errorCount: number;
  rateLimitCount: number;
  lastStatus: string;
  lastCheckedAt: string | null;
  totalLatencyMs: number;
}

const telemetryMap: Record<string, InternalTelemetry> = {
  VirusTotal: {
    name: 'VirusTotal',
    keyRequired: true,
    configuredFn: () => Boolean(process.env.VIRUSTOTAL_API_KEY?.trim()),
    missingKeyHint: 'VIRUSTOTAL_API_KEY is missing',
    status: process.env.VIRUSTOTAL_API_KEY?.trim() ? 'Checking' : 'Unavailable',
    statusReason: process.env.VIRUSTOTAL_API_KEY?.trim()
      ? 'Configured; pending live verification'
      : 'VIRUSTOTAL_API_KEY is not configured',
    totalRequests: 0,
    successCount: 0,
    errorCount: 0,
    rateLimitCount: 0,
    lastStatus: process.env.VIRUSTOTAL_API_KEY?.trim() ? 'Pending check' : 'Unavailable (API key missing)',
    lastCheckedAt: null,
    totalLatencyMs: 0,
  },
  GoogleSafeBrowsing: {
    name: 'Google Safe Browsing',
    keyRequired: true,
    configuredFn: () => Boolean(process.env.GOOGLE_SAFE_BROWSING_API_KEY?.trim()),
    missingKeyHint: 'GOOGLE_SAFE_BROWSING_API_KEY is missing',
    status: process.env.GOOGLE_SAFE_BROWSING_API_KEY?.trim() ? 'Checking' : 'Unavailable',
    statusReason: process.env.GOOGLE_SAFE_BROWSING_API_KEY?.trim()
      ? 'Configured; pending live verification'
      : 'GOOGLE_SAFE_BROWSING_API_KEY is not configured',
    totalRequests: 0,
    successCount: 0,
    errorCount: 0,
    rateLimitCount: 0,
    lastStatus: process.env.GOOGLE_SAFE_BROWSING_API_KEY?.trim() ? 'Pending check' : 'Unavailable (API key missing)',
    lastCheckedAt: null,
    totalLatencyMs: 0,
  },
  URLhaus: {
    name: 'URLhaus',
    keyRequired: true,
    configuredFn: () => Boolean(process.env.URLHAUS_AUTH_KEY?.trim()),
    missingKeyHint: 'URLHAUS_AUTH_KEY is missing (required by abuse.ch API)',
    status: process.env.URLHAUS_AUTH_KEY?.trim() ? 'Checking' : 'Unavailable',
    statusReason: process.env.URLHAUS_AUTH_KEY?.trim()
      ? 'Configured; pending live verification'
      : 'URLHAUS_AUTH_KEY is not configured (HTTP 401 without key)',
    totalRequests: 0,
    successCount: 0,
    errorCount: 0,
    rateLimitCount: 0,
    lastStatus: process.env.URLHAUS_AUTH_KEY?.trim() ? 'Pending check' : 'Unavailable (API key missing)',
    lastCheckedAt: null,
    totalLatencyMs: 0,
  },
  PhishTank: {
    name: 'PhishTank',
    keyRequired: false,
    configuredFn: () => true, // Public checkurl API endpoint works without mandatory app_key
    missingKeyHint: '',
    status: 'Checking',
    statusReason: process.env.PHISHTANK_API_KEY?.trim()
      ? 'Configured; pending live verification'
      : 'Public mode (PHISHTANK_API_KEY optional); pending verification',
    totalRequests: 0,
    successCount: 0,
    errorCount: 0,
    rateLimitCount: 0,
    lastStatus: 'Pending check',
    lastCheckedAt: null,
    totalLatencyMs: 0,
  },
  GeminiAI: {
    name: 'Gemini AI',
    keyRequired: true,
    configuredFn: () =>
      Boolean(
        process.env.GEMINI_API_KEY?.trim() &&
          process.env.GEMINI_API_KEY !== 'MY_GEMINI_API_KEY'
      ),
    missingKeyHint: 'GEMINI_API_KEY is missing',
    status:
      process.env.GEMINI_API_KEY?.trim() && process.env.GEMINI_API_KEY !== 'MY_GEMINI_API_KEY'
        ? 'Checking'
        : 'Unavailable',
    statusReason:
      process.env.GEMINI_API_KEY?.trim() && process.env.GEMINI_API_KEY !== 'MY_GEMINI_API_KEY'
        ? 'Configured; pending live verification'
        : 'GEMINI_API_KEY is not configured',
    totalRequests: 0,
    successCount: 0,
    errorCount: 0,
    rateLimitCount: 0,
    lastStatus:
      process.env.GEMINI_API_KEY?.trim() && process.env.GEMINI_API_KEY !== 'MY_GEMINI_API_KEY'
        ? 'Pending check'
        : 'Unavailable (API key missing)',
    lastCheckedAt: null,
    totalLatencyMs: 0,
  },
  TelegramBot: {
    name: 'Telegram Bot API',
    keyRequired: true,
    configuredFn: () => Boolean(process.env.TELEGRAM_BOT_TOKEN?.trim()),
    missingKeyHint: 'TELEGRAM_BOT_TOKEN is missing',
    status: process.env.TELEGRAM_BOT_TOKEN?.trim() ? 'Checking' : 'Unavailable',
    statusReason: process.env.TELEGRAM_BOT_TOKEN?.trim()
      ? 'Configured; pending live verification'
      : 'TELEGRAM_BOT_TOKEN is not configured',
    totalRequests: 0,
    successCount: 0,
    errorCount: 0,
    rateLimitCount: 0,
    lastStatus: process.env.TELEGRAM_BOT_TOKEN?.trim() ? 'Pending check' : 'Unavailable (Bot token missing)',
    lastCheckedAt: null,
    totalLatencyMs: 0,
  },
};

export function recordApiMetric(
  key: keyof typeof telemetryMap,
  outcome: 'success' | 'error' | 'rate_limited' | 'unavailable',
  latencyMs: number,
  statusText: string
) {
  const entry = telemetryMap[key];
  if (!entry) return;
  entry.totalRequests += 1;
  if (outcome === 'success') {
    entry.successCount += 1;
    entry.status = 'Available';
  } else if (outcome === 'rate_limited') {
    entry.rateLimitCount += 1;
    entry.status = 'Error';
  } else if (outcome === 'unavailable') {
    entry.errorCount += 1;
    entry.status = 'Unavailable';
  } else {
    entry.errorCount += 1;
    entry.status = entry.configuredFn() ? 'Error' : 'Unavailable';
  }
  entry.totalLatencyMs += latencyMs;
  entry.lastStatus = statusText;
  entry.statusReason = statusText;
  entry.lastCheckedAt = new Date().toISOString();
}

export function getApiTelemetrySnapshot(): ApiServiceTelemetry[] {
  return Object.values(telemetryMap).map((entry) => {
    const configured = entry.configuredFn();
    const status: ApiAvailabilityStatus = !configured ? 'Unavailable' : entry.status;
    const statusReason = !configured ? entry.missingKeyHint : entry.statusReason;

    return {
      name: entry.name,
      keyRequired: entry.keyRequired,
      configured,
      status,
      statusReason,
      totalRequests: entry.totalRequests,
      successCount: entry.successCount,
      errorCount: entry.errorCount,
      rateLimitCount: entry.rateLimitCount,
      lastStatus: configured ? entry.lastStatus : `Unavailable (${entry.missingKeyHint})`,
      lastCheckedAt: entry.lastCheckedAt,
      avgLatencyMs:
        entry.totalRequests > 0
          ? Math.round(entry.totalLatencyMs / entry.totalRequests)
          : 0,
    };
  });
}

async function queryVirusTotal(url: string): Promise<ThreatIntelResult> {
  const source: ThreatIntelSourceName = 'VirusTotal';
  const checkedAt = new Date().toISOString();
  const apiKey = process.env.VIRUSTOTAL_API_KEY?.trim();

  if (!apiKey) {
    telemetryMap.VirusTotal.status = 'Unavailable';
    telemetryMap.VirusTotal.statusReason = 'VIRUSTOTAL_API_KEY is not configured.';
    return {
      source,
      verdict: 'unavailable',
      details: 'Unavailable: VIRUSTOTAL_API_KEY is not configured.',
      checkedAt,
    };
  }

  const start = Date.now();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);

  try {
    const urlId = Buffer.from(url).toString('base64url');
    const res = await fetch(`https://www.virustotal.com/api/v3/urls/${urlId}`, {
      headers: { 'x-apikey': apiKey, Accept: 'application/json' },
      signal: controller.signal,
    });
    clearTimeout(timer);
    const latencyMs = Date.now() - start;

    if (res.status === 429) {
      recordApiMetric('VirusTotal', 'rate_limited', latencyMs, 'Rate limited (429)');
      return { source, verdict: 'rate_limited', details: 'VirusTotal API rate limit exceeded.', checkedAt, latencyMs };
    }
    if (res.status === 404) {
      recordApiMetric('VirusTotal', 'success', latencyMs, 'Available (No prior report)');
      return { source, verdict: 'clean', details: 'No prior VirusTotal threat record for this exact URL.', checkedAt, latencyMs };
    }
    if (!res.ok) {
      recordApiMetric('VirusTotal', 'error', latencyMs, `HTTP ${res.status}`);
      return { source, verdict: 'error', details: `VirusTotal API error: HTTP ${res.status}.`, checkedAt, latencyMs };
    }

    const json = (await res.json()) as {
      data?: { attributes?: { last_analysis_stats?: { malicious?: number; suspicious?: number; harmless?: number } } };
    };
    const stats = json?.data?.attributes?.last_analysis_stats;
    if (!stats || typeof stats.malicious !== 'number') {
      recordApiMetric('VirusTotal', 'error', latencyMs, 'Unexpected JSON schema');
      return { source, verdict: 'error', details: 'VirusTotal returned an unexpected response format.', checkedAt, latencyMs };
    }

    const malicious = stats.malicious ?? 0;
    const suspicious = stats.suspicious ?? 0;
    const harmless = stats.harmless ?? 0;

    recordApiMetric('VirusTotal', 'success', latencyMs, `Available (${malicious} malicious)`);

    if (malicious >= 2) {
      return {
        source,
        verdict: 'malicious',
        details: `${malicious} security vendor(s) flagged this URL as malicious (${suspicious} suspicious, ${harmless} clean).`,
        checkedAt,
        latencyMs,
      };
    }
    if (malicious === 1 || suspicious >= 2) {
      return {
        source,
        verdict: 'suspicious',
        details: `${malicious} malicious and ${suspicious} suspicious vendor detections.`,
        checkedAt,
        latencyMs,
      };
    }
    return {
      source,
      verdict: 'clean',
      details: `0 malicious detections across VirusTotal vendors (${harmless} clean).`,
      checkedAt,
      latencyMs,
    };
  } catch (err) {
    clearTimeout(timer);
    const latencyMs = Date.now() - start;
    const msg = err instanceof Error ? err.message : 'Request error';
    recordApiMetric('VirusTotal', 'error', latencyMs, msg);
    return { source, verdict: 'error', details: `VirusTotal check failed: ${msg}`, checkedAt, latencyMs };
  }
}

async function queryGoogleSafeBrowsing(url: string): Promise<ThreatIntelResult> {
  const source: ThreatIntelSourceName = 'GoogleSafeBrowsing';
  const checkedAt = new Date().toISOString();
  const apiKey = process.env.GOOGLE_SAFE_BROWSING_API_KEY?.trim();

  if (!apiKey) {
    telemetryMap.GoogleSafeBrowsing.status = 'Unavailable';
    telemetryMap.GoogleSafeBrowsing.statusReason = 'GOOGLE_SAFE_BROWSING_API_KEY is not configured.';
    return {
      source,
      verdict: 'unavailable',
      details: 'Unavailable: GOOGLE_SAFE_BROWSING_API_KEY is not configured.',
      checkedAt,
    };
  }

  const start = Date.now();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);

  try {
    const res = await fetch(
      `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(apiKey)}`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        signal: controller.signal,
        body: JSON.stringify({
          client: { clientId: 'ching-jang-detection', clientVersion: '1.0.0' },
          threatInfo: {
            threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'],
            platformTypes: ['ANY_PLATFORM'],
            threatEntryTypes: ['URL'],
            threatEntries: [{ url }],
          },
        }),
      }
    );
    clearTimeout(timer);
    const latencyMs = Date.now() - start;

    if (res.status === 429) {
      recordApiMetric('GoogleSafeBrowsing', 'rate_limited', latencyMs, 'Rate limited (429)');
      return { source, verdict: 'rate_limited', details: 'Google Safe Browsing rate limit exceeded.', checkedAt, latencyMs };
    }
    if (!res.ok) {
      recordApiMetric('GoogleSafeBrowsing', 'error', latencyMs, `HTTP ${res.status}`);
      return { source, verdict: 'error', details: `Google Safe Browsing returned HTTP ${res.status}.`, checkedAt, latencyMs };
    }

    const json = (await res.json()) as { matches?: Array<{ threatType?: string }> };
    if (!json || typeof json !== 'object') {
      recordApiMetric('GoogleSafeBrowsing', 'error', latencyMs, 'Unexpected JSON payload');
      return { source, verdict: 'error', details: 'Google Safe Browsing returned an invalid response.', checkedAt, latencyMs };
    }

    const matches = Array.isArray(json.matches) ? json.matches : [];
    recordApiMetric('GoogleSafeBrowsing', 'success', latencyMs, `Available (${matches.length} match)`);

    if (matches.length > 0) {
      const types = Array.from(new Set(matches.map((m) => m.threatType).filter(Boolean))).join(', ');
      return {
        source,
        verdict: 'malicious',
        details: `Threat match found: ${types || 'SOCIAL_ENGINEERING'}.`,
        checkedAt,
        latencyMs,
      };
    }

    return {
      source,
      verdict: 'clean',
      details: 'No active threat matches in Google Safe Browsing.',
      checkedAt,
      latencyMs,
    };
  } catch (err) {
    clearTimeout(timer);
    const latencyMs = Date.now() - start;
    const msg = err instanceof Error ? err.message : 'Request error';
    recordApiMetric('GoogleSafeBrowsing', 'error', latencyMs, msg);
    return { source, verdict: 'error', details: `Google Safe Browsing check failed: ${msg}`, checkedAt, latencyMs };
  }
}

async function queryUrlhaus(url: string): Promise<ThreatIntelResult> {
  const source: ThreatIntelSourceName = 'URLhaus';
  const checkedAt = new Date().toISOString();
  const authKey = process.env.URLHAUS_AUTH_KEY?.trim();

  if (!authKey) {
    telemetryMap.URLhaus.status = 'Unavailable';
    telemetryMap.URLhaus.statusReason = 'URLHAUS_AUTH_KEY is not configured.';
    return {
      source,
      verdict: 'unavailable',
      details: 'Unavailable: URLHAUS_AUTH_KEY is not configured.',
      checkedAt,
    };
  }

  const start = Date.now();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);

  try {
    const headers: Record<string, string> = {
      'Content-Type': 'application/x-www-form-urlencoded',
      'Auth-Key': authKey,
    };

    const body = new URLSearchParams({ url }).toString();
    const res = await fetch('https://urlhaus-api.abuse.ch/v1/url/', {
      method: 'POST',
      headers,
      body,
      signal: controller.signal,
    });
    clearTimeout(timer);
    const latencyMs = Date.now() - start;

    if (res.status === 429) {
      recordApiMetric('URLhaus', 'rate_limited', latencyMs, 'Rate limited (429)');
      return { source, verdict: 'rate_limited', details: 'URLhaus rate limit exceeded.', checkedAt, latencyMs };
    }
    if (res.status === 401 || res.status === 403) {
      recordApiMetric('URLhaus', 'error', latencyMs, `Auth rejected (${res.status})`);
      return {
        source,
        verdict: 'error',
        details: `URLhaus rejected URLHAUS_AUTH_KEY (HTTP ${res.status}).`,
        checkedAt,
        latencyMs,
      };
    }
    if (!res.ok) {
      recordApiMetric('URLhaus', 'error', latencyMs, `HTTP ${res.status}`);
      return { source, verdict: 'error', details: `URLhaus returned HTTP ${res.status}.`, checkedAt, latencyMs };
    }

    const json = (await res.json()) as {
      query_status?: string;
      threat?: string;
      url_status?: string;
    };
    if (!json || typeof json.query_status !== 'string') {
      recordApiMetric('URLhaus', 'error', latencyMs, 'Unexpected JSON payload');
      return { source, verdict: 'error', details: 'URLhaus returned an invalid response format.', checkedAt, latencyMs };
    }

    recordApiMetric('URLhaus', 'success', latencyMs, `Available (${json.query_status})`);

    if (json.query_status === 'ok') {
      return {
        source,
        verdict: 'malicious',
        details: `Listed in URLhaus malware database (${json.threat || 'malware_download'}, status: ${json.url_status || 'active'}).`,
        checkedAt,
        latencyMs,
      };
    }
    return {
      source,
      verdict: 'clean',
      details: 'Not listed in URLhaus malware URL database.',
      checkedAt,
      latencyMs,
    };
  } catch (err) {
    clearTimeout(timer);
    const latencyMs = Date.now() - start;
    const msg = err instanceof Error ? err.message : 'Request error';
    recordApiMetric('URLhaus', 'error', latencyMs, msg);
    return { source, verdict: 'error', details: `URLhaus request error: ${msg}`, checkedAt, latencyMs };
  }
}

function getOptionalPhishTankKey(): string | undefined {
  const raw = process.env.PHISHTANK_API_KEY?.trim();
  if (!raw) return undefined;
  const upper = raw.toUpperCase();
  if (
    upper === 'MY_PHISHTANK_API_KEY' ||
    upper === 'YOUR_PHISHTANK_API_KEY' ||
    upper === 'DISABLED' ||
    upper === 'NONE'
  ) {
    return undefined;
  }
  return raw;
}

export async function queryPhishTank(url: string): Promise<ThreatIntelResult> {
  const source: ThreatIntelSourceName = 'PhishTank';
  const checkedAt = new Date().toISOString();
  const apiKey = getOptionalPhishTankKey();

  const start = Date.now();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);

  try {
    const params = new URLSearchParams({ url, format: 'json' });
    if (apiKey) params.set('app_key', apiKey);

    const res = await fetch('https://checkurl.phishtank.com/checkurl/', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        'User-Agent': 'phishtank/ching-jang-detection',
      },
      body: params.toString(),
      signal: controller.signal,
    });
    clearTimeout(timer);
    const latencyMs = Date.now() - start;

    if (res.status === 429 || res.status === 509) {
      const reason = `PhishTank unavailable (rate limit exceeded, HTTP ${res.status}).`;
      recordApiMetric('PhishTank', 'unavailable', latencyMs, reason);
      return {
        source,
        verdict: 'unavailable',
        details: reason,
        checkedAt,
        latencyMs,
      };
    }

    if (res.status === 401 || res.status === 403) {
      const reason = apiKey
        ? `PhishTank unavailable (API key rejected, HTTP ${res.status}).`
        : `PhishTank unavailable (public access restricted, HTTP ${res.status}).`;
      recordApiMetric('PhishTank', 'unavailable', latencyMs, reason);
      return {
        source,
        verdict: 'unavailable',
        details: reason,
        checkedAt,
        latencyMs,
      };
    }

    if (!res.ok) {
      const reason = `PhishTank unavailable (HTTP ${res.status}).`;
      recordApiMetric('PhishTank', 'unavailable', latencyMs, reason);
      return {
        source,
        verdict: 'unavailable',
        details: reason,
        checkedAt,
        latencyMs,
      };
    }

    const rawBody = await res.text();
    let json: {
      meta?: { status?: string };
      errortext?: string;
      results?: { in_database?: boolean; valid?: boolean; verified?: boolean };
    };
    try {
      json = JSON.parse(rawBody) as typeof json;
    } catch {
      const reason = 'PhishTank unavailable (invalid non-JSON response).';
      recordApiMetric('PhishTank', 'unavailable', latencyMs, reason);
      return {
        source,
        verdict: 'unavailable',
        details: reason,
        checkedAt,
        latencyMs,
      };
    }

    if (json?.meta?.status === 'error' || json?.errortext) {
      const reason = `PhishTank unavailable (${json.errortext || 'service error'}).`;
      recordApiMetric('PhishTank', 'unavailable', latencyMs, reason);
      return {
        source,
        verdict: 'unavailable',
        details: reason,
        checkedAt,
        latencyMs,
      };
    }

    if (!json?.results || typeof json.results.in_database !== 'boolean') {
      const reason = 'PhishTank unavailable (unexpected response format).';
      recordApiMetric('PhishTank', 'unavailable', latencyMs, reason);
      return {
        source,
        verdict: 'unavailable',
        details: reason,
        checkedAt,
        latencyMs,
      };
    }

    recordApiMetric(
      'PhishTank',
      'success',
      latencyMs,
      apiKey ? 'Available (API key OK)' : 'Available (public mode, no API key)'
    );

    if (json.results.in_database && json.results.valid && json.results.verified) {
      return {
        source,
        verdict: 'malicious',
        details: 'Verified active phishing URL in PhishTank database.',
        checkedAt,
        latencyMs,
      };
    }
    if (json.results.in_database && json.results.valid) {
      return {
        source,
        verdict: 'suspicious',
        details: 'Reported active phishing URL pending community verification in PhishTank.',
        checkedAt,
        latencyMs,
      };
    }
    return {
      source,
      verdict: 'clean',
      details: json.results.in_database
        ? 'Not an active valid phish (unverified or historical invalid PhishTank entry).'
        : 'Not listed as an active phish in PhishTank.',
      checkedAt,
      latencyMs,
    };
  } catch (err) {
    clearTimeout(timer);
    const latencyMs = Date.now() - start;
    const msg = err instanceof Error ? err.message : 'Request error';
    const reason = `PhishTank unavailable (${msg}).`;
    recordApiMetric('PhishTank', 'unavailable', latencyMs, reason);
    return {
      source,
      verdict: 'unavailable',
      details: reason,
      checkedAt,
      latencyMs,
    };
  }
}

export async function runThreatIntelligenceChecks(url: string): Promise<ThreatIntelResult[]> {
  return Promise.all([
    queryVirusTotal(url),
    queryGoogleSafeBrowsing(url),
    queryUrlhaus(url),
    queryPhishTank(url),
  ]);
}

async function probeGeminiConnection(): Promise<void> {
  const apiKey = process.env.GEMINI_API_KEY?.trim();
  if (!apiKey || apiKey === 'MY_GEMINI_API_KEY') {
    telemetryMap.GeminiAI.status = 'Unavailable';
    telemetryMap.GeminiAI.statusReason = 'GEMINI_API_KEY is not configured.';
    telemetryMap.GeminiAI.lastCheckedAt = new Date().toISOString();
    return;
  }
  const start = Date.now();
  try {
    const ai = new GoogleGenAI({ apiKey });
    const res = await Promise.race([
      ai.models.generateContent({
        model: 'gemini-4-hydrogen',
        contents: 'Reply with OK',
        config: { thinkingConfig: { thinkingLevel: ThinkingLevel.LOW } },
      }),
      new Promise<never>((_resolve, reject) =>
        setTimeout(() => reject(new Error('Gemini probe timeout')), 12000)
      ),
    ]);
    if (!res.text?.trim()) {
      throw new Error('Empty Gemini response');
    }
    recordApiMetric('GeminiAI', 'success', Date.now() - start, 'Available (OK)');
  } catch (err) {
    const raw = err instanceof Error ? err.message : 'Gemini probe failed';
    const isRateLimit =
      raw.includes('429') || raw.includes('RESOURCE_EXHAUSTED') || raw.toLowerCase().includes('quota');
    recordApiMetric(
      'GeminiAI',
      isRateLimit ? 'rate_limited' : 'error',
      Date.now() - start,
      isRateLimit ? 'Rate limit or daily quota exceeded (HTTP 429)' : raw.slice(0, 180)
    );
  }
}

async function probeTelegramConnection(): Promise<void> {
  const token = process.env.TELEGRAM_BOT_TOKEN?.trim();
  if (!token) {
    telemetryMap.TelegramBot.status = 'Unavailable';
    telemetryMap.TelegramBot.statusReason = 'TELEGRAM_BOT_TOKEN is not configured.';
    telemetryMap.TelegramBot.lastCheckedAt = new Date().toISOString();
    return;
  }
  const start = Date.now();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  try {
    const res = await fetch(`https://api.telegram.org/bot${token}/getMe`, {
      signal: controller.signal,
    });
    clearTimeout(timer);
    if (!res.ok) {
      recordApiMetric('TelegramBot', 'error', Date.now() - start, `HTTP ${res.status}`);
      return;
    }
    const json = (await res.json()) as { ok?: boolean };
    if (!json.ok) {
      recordApiMetric('TelegramBot', 'error', Date.now() - start, 'Telegram getMe returned ok=false');
      return;
    }
    recordApiMetric('TelegramBot', 'success', Date.now() - start, 'Available (getMe OK)');
  } catch (err) {
    clearTimeout(timer);
    recordApiMetric(
      'TelegramBot',
      'error',
      Date.now() - start,
      err instanceof Error ? err.message : 'Telegram probe failed'
    );
  }
}

let activeProbePromise: Promise<ApiServiceTelemetry[]> | null = null;

/**
 * Runs real non-destructive connectivity checks against all configured APIs and
 * marks unconfigured APIs as Unavailable without fabricating any success states.
 */
export async function probeAllExternalApis(): Promise<ApiServiceTelemetry[]> {
  if (activeProbePromise) return activeProbePromise;

  activeProbePromise = (async () => {
    for (const entry of Object.values(telemetryMap)) {
      entry.status = entry.configuredFn() ? 'Checking' : 'Unavailable';
    }

    await Promise.all([
      runThreatIntelligenceChecks('https://example.com/'),
      probeGeminiConnection(),
      probeTelegramConnection(),
    ]);

    return getApiTelemetrySnapshot();
  })().finally(() => {
    activeProbePromise = null;
  });

  return activeProbePromise;
}
