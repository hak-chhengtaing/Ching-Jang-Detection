import dns from 'node:dns/promises';
import tls from 'node:tls';
import type { EvidenceItem, UrlTechnicalDetails } from '../src/shared/types';
import {
  extractUrlsFromText,
  isPrivateOrReservedIp,
  validateSafeHttpUrl,
} from '../src/shared/urlAnalyzer';

const MAX_REDIRECTS = 3;
const FETCH_TIMEOUT_MS = 7000;
const MAX_RESPONSE_BYTES = 512 * 1024; // 512 KB cap

export interface SafeUrlInspectResult {
  details: UrlTechnicalDetails;
  evidence: EvidenceItem[];
  htmlSnippet: string;
}

async function resolveAndVerifyPublicHost(hostname: string): Promise<string[]> {
  const cleanHost = hostname.replace(/^\[|\]$/g, '');
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(cleanHost) || cleanHost.includes(':')) {
    if (isPrivateOrReservedIp(cleanHost)) {
      throw new Error('Blocked private or reserved IP address.');
    }
    return [cleanHost];
  }

  const records = await dns.lookup(cleanHost, { all: true });
  if (!records || records.length === 0) {
    throw new Error('DNS resolution returned no addresses.');
  }

  const ips = records.map((r) => r.address);
  for (const ip of ips) {
    if (isPrivateOrReservedIp(ip)) {
      throw new Error(`DNS resolved to blocked private/reserved IP (${ip}).`);
    }
  }
  return Array.from(new Set(ips));
}

function inspectTlsCert(
  hostname: string,
  port: number
): Promise<{ valid: boolean; issuer?: string; subject?: string; validTo?: string; error?: string }> {
  return new Promise((resolve) => {
    const socket = tls.connect(
      {
        host: hostname,
        port,
        servername: hostname,
        rejectUnauthorized: false,
        timeout: 4000,
      },
      () => {
        try {
          const authorized = socket.authorized;
          const cert = socket.getPeerCertificate();
          socket.end();
          if (!cert || Object.keys(cert).length === 0) {
            resolve({ valid: false, error: 'No peer certificate presented.' });
            return;
          }
          const toText = (v: string | string[] | undefined): string | undefined =>
            Array.isArray(v) ? v.join(', ') : v;
          resolve({
            valid: Boolean(authorized),
            issuer: toText(cert.issuer?.O) || toText(cert.issuer?.CN) || 'Unknown Issuer',
            subject: toText(cert.subject?.CN) || hostname,
            validTo: cert.valid_to,
            error: authorized ? undefined : String(socket.authorizationError || 'Untrusted certificate'),
          });
        } catch (err) {
          socket.destroy();
          resolve({
            valid: false,
            error: err instanceof Error ? err.message : 'TLS inspection failed',
          });
        }
      }
    );

    socket.on('timeout', () => {
      socket.destroy();
      resolve({ valid: false, error: 'TLS handshake timed out.' });
    });

    socket.on('error', (err) => {
      socket.destroy();
      resolve({ valid: false, error: err.message });
    });
  });
}

export async function safeInspectUrl(normalizedUrl: string): Promise<SafeUrlInspectResult> {
  const parsedInitial = new URL(normalizedUrl);
  const evidence: EvidenceItem[] = [];
  const redirectChain: string[] = [parsedInitial.toString()];
  let resolvedIps: string[] = [];
  let sslInfo: UrlTechnicalDetails['ssl'] | undefined;
  let currentUrl = parsedInitial;

  try {
    resolvedIps = await resolveAndVerifyPublicHost(currentUrl.hostname);
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'DNS check failed';
    return {
      details: {
        normalizedUrl,
        hostname: currentUrl.hostname,
        protocol: currentUrl.protocol,
        resolvedIps: [],
        redirectChain,
        fetchError: msg,
      },
      evidence,
      htmlSnippet: '',
    };
  }

  if (currentUrl.protocol === 'https:') {
    const port = currentUrl.port ? Number(currentUrl.port) : 443;
    sslInfo = await inspectTlsCert(currentUrl.hostname, port);
    if (!sslInfo.valid) {
      evidence.push({
        id: 'ssl_invalid_cert',
        category: 'technical',
        severity: 'high',
        weight: 22,
        descriptionEn: `SSL/TLS certificate validation failed: ${sslInfo.error ?? 'untrusted certificate'}.`,
        descriptionKm: `ការផ្ទៀងផ្ទាត់វិញ្ញាបនបត្រ SSL/TLS បានបរាជ័យ៖ ${sslInfo.error ?? 'វិញ្ញាបនបត្រមិនគួរឱ្យទុកចិត្ត'}។`,
      });
    }
  }

  let finalResponse: Response | null = null;
  let fetchError: string | undefined;

  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);

    try {
      const res = await fetch(currentUrl.toString(), {
        method: 'GET',
        redirect: 'manual',
        signal: controller.signal,
        headers: {
          'User-Agent': 'Ching-Jang-Detection-Inspector/1.0 (+security-analysis)',
          Accept: 'text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.5',
        },
      });
      clearTimeout(timer);

      if (res.status >= 300 && res.status < 400) {
        const location = res.headers.get('location');
        if (!location) {
          finalResponse = res;
          break;
        }
        const nextResolved = new URL(location, currentUrl).toString();
        const nextCheck = validateSafeHttpUrl(nextResolved);
        if (!nextCheck.valid || !nextCheck.parsed) {
          fetchError = nextCheck.errorEn ?? 'Redirect target blocked by SSRF policy.';
          evidence.push({
            id: 'redirect_blocked_ssrf',
            category: 'technical',
            severity: 'high',
            weight: 25,
            descriptionEn: 'Website attempted to redirect to a restricted or invalid destination.',
            descriptionKm: 'គេហទំព័របានព្យាយាមប្តូរទិសដៅទៅកាន់អាសយដ្ឋានដែលត្រូវបានហាមឃាត់ ឬមិនត្រឹមត្រូវ។',
          });
          break;
        }
        await resolveAndVerifyPublicHost(nextCheck.parsed.hostname);
        redirectChain.push(nextCheck.parsed.toString());
        currentUrl = nextCheck.parsed;
        if (hop === MAX_REDIRECTS) {
          evidence.push({
            id: 'excessive_redirects',
            category: 'technical',
            severity: 'medium',
            weight: 12,
            descriptionEn: `Exceeded maximum redirect limit (${MAX_REDIRECTS} hops).`,
            descriptionKm: `លើសចំនួនការប្តូរទិសដៅអតិបរមា (${MAX_REDIRECTS} ដង)។`,
          });
        }
        continue;
      }

      finalResponse = res;
      break;
    } catch (err) {
      clearTimeout(timer);
      fetchError = err instanceof Error ? err.message : 'Network request failed';
      break;
    }
  }

  if (redirectChain.length > 1) {
    const startHost = parsedInitial.hostname.toLowerCase();
    const endHost = new URL(redirectChain[redirectChain.length - 1]).hostname.toLowerCase();
    if (startHost !== endHost) {
      evidence.push({
        id: 'cross_domain_redirect',
        category: 'technical',
        severity: 'medium',
        weight: 14,
        descriptionEn: `Redirects across domains from ${startHost} to ${endHost}.`,
        descriptionKm: `ប្តូរទិសដៅឆ្លងដែនពី ${startHost} ទៅកាន់ ${endHost}។`,
      });
    }
  }

  let pageTitle = '';
  let hasLoginForm = false;
  let hasPaymentOrOtpForm = false;
  let externalLinksCount = 0;
  const downloadLinks: string[] = [];
  let htmlSnippet = '';

  if (finalResponse) {
    try {
      const reader = finalResponse.body?.getReader();
      const chunks: Uint8Array[] = [];
      let received = 0;
      if (reader) {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          if (value) {
            received += value.byteLength;
            if (received > MAX_RESPONSE_BYTES) {
              chunks.push(value.slice(0, Math.max(0, MAX_RESPONSE_BYTES - (received - value.byteLength))));
              await reader.cancel();
              break;
            }
            chunks.push(value);
          }
        }
      }

      const rawText = Buffer.concat(chunks).toString('utf8');
      const titleMatch = rawText.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
      pageTitle = titleMatch ? titleMatch[1].replace(/\s+/g, ' ').trim().slice(0, 140) : '';

      hasLoginForm = /<input[^>]+type=["']?password["']?/i.test(rawText);
      hasPaymentOrOtpForm =
        /\b(otp|cvv|card[-_\s]?number|seed[-_\s]?phrase|pin[-_\s]?code)\b/i.test(rawText) &&
        /<form\b/i.test(rawText);

      const links = extractUrlsFromText(rawText);
      const targetHost = currentUrl.hostname.toLowerCase();
      externalLinksCount = links.filter((l) => {
        try {
          return new URL(l).hostname.toLowerCase() !== targetHost;
        } catch {
          return false;
        }
      }).length;

      for (const l of links) {
        if (/\.(exe|apk|scr|bat|ps1|vbs|msi|zip)(\?|$)/i.test(l)) {
          downloadLinks.push(l);
        }
      }

      if (hasPaymentOrOtpForm) {
        evidence.push({
          id: 'html_otp_payment_form',
          category: 'content',
          severity: 'high',
          weight: 22,
          descriptionEn: 'Page contains an HTML form requesting OTP, card details, PIN, or recovery phrase.',
          descriptionKm: 'ទំព័រមានទម្រង់បញ្ចូលព័ត៌មានដែលស្នើសុំ OTP, លេខកាត, PIN ឬឃ្លាសម្ងាត់។',
        });
      } else if (hasLoginForm) {
        evidence.push({
          id: 'html_password_form',
          category: 'content',
          severity: 'info',
          weight: 6,
          descriptionEn: 'Page contains a password login form; verify domain authenticity before entering credentials.',
          descriptionKm: 'ទំព័រមានទម្រង់បញ្ចូលពាក្យសម្ងាត់; សូមផ្ទៀងផ្ទាត់ភាពត្រឹមត្រូវនៃដែនមុនពេលចូលប្រើ។',
        });
      }

      if (downloadLinks.length > 0) {
        evidence.push({
          id: 'html_suspicious_download_links',
          category: 'technical',
          severity: 'medium',
          weight: 16,
          descriptionEn: `Found ${downloadLinks.length} direct executable/archive download link(s) on the page.`,
          descriptionKm: `រកឃើញតំណភ្ជាប់ទាញយកឯកសារដំឡើង ឬបណ្ណសារចំនួន ${downloadLinks.length} នៅលើទំព័រ។`,
        });
      }

      // Strip scripts/styles for clean AI context
      htmlSnippet = rawText
        .replace(/<script[\s\S]*?<\/script>/gi, ' ')
        .replace(/<style[\s\S]*?<\/style>/gi, ' ')
        .replace(/<[^>]+>/g, ' ')
        .replace(/\s+/g, ' ')
        .trim()
        .slice(0, 3500);
    } catch (err) {
      fetchError = err instanceof Error ? err.message : 'Failed reading page content';
    }
  }

  return {
    details: {
      normalizedUrl,
      hostname: currentUrl.hostname,
      protocol: currentUrl.protocol,
      resolvedIps,
      redirectChain,
      httpStatus: finalResponse?.status,
      pageTitle: pageTitle || undefined,
      hasLoginForm,
      hasPaymentOrOtpForm,
      externalLinksCount,
      downloadLinks: downloadLinks.slice(0, 5),
      ssl: sslInfo,
      fetchError,
    },
    evidence,
    htmlSnippet,
  };
}
