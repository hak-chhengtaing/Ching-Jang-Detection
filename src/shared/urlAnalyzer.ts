import type { EvidenceItem } from './types';

export interface UrlValidationResult {
  valid: boolean;
  normalizedUrl?: string;
  parsed?: URL;
  errorEn?: string;
  errorKm?: string;
}

const KNOWN_BRANDS: Array<{ name: string; domains: string[]; keywords: string[] }> = [
  { name: 'ABA Bank', domains: ['ababank.com'], keywords: ['ababank', 'aba-bank', 'aba-pay', 'abapay'] },
  { name: 'ACLEDA Bank', domains: ['acledabank.com.kh'], keywords: ['acleda', 'acledabank'] },
  { name: 'Wing Bank', domains: ['wingbank.com.kh', 'wingmoney.com'], keywords: ['wingbank', 'wingmoney'] },
  { name: 'PayPal', domains: ['paypal.com'], keywords: ['paypal', 'paypa1'] },
  { name: 'Google', domains: ['google.com', 'accounts.google.com'], keywords: ['google', 'g00gle', 'gmail'] },
  { name: 'Microsoft', domains: ['microsoft.com', 'login.microsoftonline.com'], keywords: ['microsoft', 'micr0soft', 'office365'] },
  { name: 'Apple', domains: ['apple.com', 'icloud.com'], keywords: ['appleid', 'icloud', 'app1e'] },
  { name: 'Telegram', domains: ['telegram.org', 't.me'], keywords: ['telegram', 'te1egram'] },
  { name: 'Binance', domains: ['binance.com'], keywords: ['binance', 'b1nance'] },
  { name: 'Meta / Facebook', domains: ['facebook.com', 'meta.com'], keywords: ['facebook', 'faceb00k', 'fb-verify'] },
  { name: 'National Bank of Cambodia', domains: ['nbc.org.kh', 'bakong.nbc.org.kh'], keywords: ['bakong', 'nbc-kh'] },
];

const URL_SHORTENERS = new Set([
  'bit.ly',
  'tinyurl.com',
  't.co',
  'cutt.ly',
  'rb.gy',
  'is.gd',
  'shorturl.at',
  'rebrand.ly',
  'ow.ly',
  'goo.gl',
  'surl.li',
]);

const SUSPICIOUS_TLDS = new Set([
  'tk',
  'ml',
  'ga',
  'cf',
  'gq',
  'xyz',
  'top',
  'click',
  'icu',
  'buzz',
  'work',
  'rest',
  'zip',
  'mov',
]);

const DANGEROUS_DOWNLOAD_EXTS = [
  '.exe',
  '.apk',
  '.scr',
  '.bat',
  '.cmd',
  '.ps1',
  '.vbs',
  '.hta',
  '.msi',
  '.dll',
  '.iso',
];

export function isPrivateOrReservedIp(ipRaw: string): boolean {
  const ip = ipRaw.trim().toLowerCase();
  if (!ip) return true;

  // Strip IPv6 zone ID if present
  const cleanIp = ip.split('%')[0];

  // IPv4-mapped IPv6 (e.g., ::ffff:127.0.0.1)
  if (cleanIp.startsWith('::ffff:')) {
    const mapped = cleanIp.slice('::ffff:'.length);
    if (mapped.includes('.')) {
      return isPrivateOrReservedIp(mapped);
    }
  }

  // IPv4 check
  const ipv4Match = cleanIp.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4Match) {
    const octets = ipv4Match.slice(1).map((n) => Number(n));
    if (octets.some((o) => o < 0 || o > 255 || Number.isNaN(o))) return true;
    const [a, b] = octets;
    if (a === 0) return true; // 0.0.0.0/8
    if (a === 10) return true; // 10.0.0.0/8
    if (a === 127) return true; // 127.0.0.0/8 loopback
    if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local / cloud metadata
    if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
    if (a === 192 && b === 168) return true; // 192.168.0.0/16
    if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
    if (a >= 224) return true; // Multicast & reserved
    return false;
  }

  // IPv6 check
  if (cleanIp.includes(':')) {
    if (cleanIp === '::' || cleanIp === '::1') return true;
    if (cleanIp.startsWith('fc') || cleanIp.startsWith('fd')) return true; // Unique local fc00::/7
    if (cleanIp.startsWith('fe8') || cleanIp.startsWith('fe9') || cleanIp.startsWith('fea') || cleanIp.startsWith('feb')) {
      return true; // Link-local fe80::/10
    }
    if (cleanIp.startsWith('ff')) return true; // Multicast
    return false;
  }

  return true;
}

export function validateSafeHttpUrl(rawInput: string): UrlValidationResult {
  const trimmed = rawInput.trim();
  if (!trimmed || trimmed.length > 2048) {
    return {
      valid: false,
      errorEn: 'Please provide a valid URL (between 1 and 2048 characters).',
      errorKm: 'សូមបញ្ចូល URL ត្រឹមត្រូវ (ចន្លោះពី 1 ដល់ 2048 តួអក្សរ)។',
    };
  }

  const candidate = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    return {
      valid: false,
      errorEn: 'Invalid URL format. Example: https://example.com',
      errorKm: 'ទម្រង់ URL មិនត្រឹមត្រូវ។ ឧទាហរណ៍៖ https://example.com',
    };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return {
      valid: false,
      errorEn: 'Only HTTP and HTTPS URLs are supported for security inspection.',
      errorKm: 'មានតែតំណភ្ជាប់ HTTP និង HTTPS ប៉ុណ្ណោះដែលត្រូវបានគាំទ្រសម្រាប់ការត្រួតពិនិត្យសុវត្ថិភាព។',
    };
  }

  const host = parsed.hostname.toLowerCase();
  if (
    !host ||
    host === 'localhost' ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host.endsWith('.localhost') ||
    (!host.includes('.') && !host.includes(':'))
  ) {
    return {
      valid: false,
      errorEn: 'Internal or localhost addresses are blocked by security policy.',
      errorKm: 'អាសយដ្ឋានផ្ទៃក្នុង ឬ localhost ត្រូវបានបិទដោយគោលការណ៍សុវត្ថិភាព។',
    };
  }

  // Block direct private IPs immediately
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.startsWith('[') || host.includes(':')) {
    const cleanHost = host.replace(/^\[|\]$/g, '');
    if (isPrivateOrReservedIp(cleanHost)) {
      return {
        valid: false,
        errorEn: 'Private, loopback, or metadata IP addresses are blocked by SSRF protection.',
        errorKm: 'អាសយដ្ឋាន IP ឯកជន ឬផ្ទៃក្នុងត្រូវបានបិទដោយប្រព័ន្ធការពារ SSRF។',
      };
    }
  }

  return {
    valid: true,
    normalizedUrl: parsed.toString(),
    parsed,
  };
}

function levenshtein(a: string, b: string): number {
  const dp: number[][] = Array.from({ length: a.length + 1 }, () =>
    Array(b.length + 1).fill(0)
  );
  for (let i = 0; i <= a.length; i++) dp[i][0] = i;
  for (let j = 0; j <= b.length; j++) dp[0][j] = j;
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(
        dp[i - 1][j] + 1,
        dp[i][j - 1] + 1,
        dp[i - 1][j - 1] + cost
      );
    }
  }
  return dp[a.length][b.length];
}

export function analyzeUrlHeuristics(parsed: URL): EvidenceItem[] {
  const evidence: EvidenceItem[] = [];
  const host = parsed.hostname.toLowerCase();
  const fullUrl = parsed.toString().toLowerCase();
  const parts = host.split('.');
  const tld = parts[parts.length - 1] ?? '';

  if (parsed.protocol === 'http:') {
    evidence.push({
      id: 'url_insecure_http',
      category: 'technical',
      severity: 'medium',
      weight: 14,
      descriptionEn: 'Uses unencrypted HTTP instead of HTTPS; traffic can be intercepted.',
      descriptionKm: 'ប្រើប្រាស់ HTTP ដែលមិនបានអ៊ិនគ្រីបជំនួស HTTPS; ទិន្នន័យអាចត្រូវបានស្ទាក់ចាប់។',
    });
  }

  if (parsed.username || parsed.password) {
    evidence.push({
      id: 'url_embedded_credentials',
      category: 'technical',
      severity: 'high',
      weight: 28,
      descriptionEn: 'Contains embedded userinfo (@) in URL, a classic phishing obfuscation technique.',
      descriptionKm: 'មានព័ត៌មានអ្នកប្រើ (@) បង្កប់ក្នុង URL ដែលជាបច្ចេកទេសបន្លំ Phishing។',
    });
  }

  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
    evidence.push({
      id: 'url_ip_literal',
      category: 'technical',
      severity: 'high',
      weight: 22,
      descriptionEn: 'Uses a raw public IP address instead of a registered domain name.',
      descriptionKm: 'ប្រើអាសយដ្ឋាន IP ផ្ទាល់ជំនួសឱ្យឈ្មោះដែន (Domain) ដែលបានចុះបញ្ជី។',
    });
  }

  if (host.includes('xn--')) {
    evidence.push({
      id: 'url_punycode_idn',
      category: 'technical',
      severity: 'high',
      weight: 24,
      descriptionEn: 'Uses Punycode (xn--) internationalized domain encoding, which can mask homoglyph lookalike attacks.',
      descriptionKm: 'ប្រើការអ៊ិនកូដ Punycode (xn--) ដែលអាចប្រើដើម្បីបន្លំអក្សរស្រដៀងគ្នា (Homoglyph)។',
    });
  }

  if (URL_SHORTENERS.has(host)) {
    evidence.push({
      id: 'url_shortener',
      category: 'technical',
      severity: 'low',
      weight: 10,
      descriptionEn: `Uses URL shortener (${host}), hiding the true final destination.`,
      descriptionKm: `ប្រើសេវាកម្មបង្រួមតំណភ្ជាប់ (${host}) ដែលលាក់អាសយដ្ឋានគោលដៅពិតប្រាកដ។`,
    });
  }

  if (SUSPICIOUS_TLDS.has(tld)) {
    evidence.push({
      id: 'url_suspicious_tld',
      category: 'technical',
      severity: 'medium',
      weight: 14,
      descriptionEn: `Domain uses high-abuse top-level domain (.${tld}).`,
      descriptionKm: `ដែនប្រើប្រាស់ផ្នែកខាងចុង (.${tld}) ដែលជារឿយៗត្រូវបានប្រើក្នុងគេហទំព័របោកប្រាស់។`,
    });
  }

  if (parts.length >= 4) {
    evidence.push({
      id: 'url_excessive_subdomains',
      category: 'technical',
      severity: 'low',
      weight: 10,
      descriptionEn: `Contains ${parts.length - 2} subdomain levels, often used to mimic trusted brands.`,
      descriptionKm: `មានកម្រិត Subdomain ច្រើន (${parts.length - 2}) ដែលជារឿយៗប្រើដើម្បីបន្លំម៉ាកយីហោល្បីៗ។`,
    });
  }

  // Brand impersonation & typosquatting check
  for (const brand of KNOWN_BRANDS) {
    const isLegitimate = brand.domains.some(
      (d) => host === d || host.endsWith(`.${d}`)
    );
    if (isLegitimate) continue;

    const matchedKeyword = brand.keywords.find((kw) => host.includes(kw));
    const sld = parts.length >= 2 ? parts[parts.length - 2] : host;
    const closeTypo = brand.keywords.some(
      (kw) => kw.length >= 5 && levenshtein(sld, kw) <= 2 && sld !== kw
    );

    if (matchedKeyword || closeTypo) {
      evidence.push({
        id: 'url_brand_impersonation',
        category: 'technical',
        severity: 'high',
        weight: 30,
        descriptionEn: `Domain structure resembles "${brand.name}" without matching its official domain (${brand.domains.join(', ')}).`,
        descriptionKm: `រចនាសម្ព័ន្ធដែនមានលក្ខណៈស្រដៀង "${brand.name}" ប៉ុន្តែមិនមែនជាដែនផ្លូវការ (${brand.domains.join(', ')}) ទេ។`,
      });
      break;
    }
  }

  // Suspicious query parameters
  const suspiciousParams = ['otp', 'pin', 'password', 'passcode', 'cvv', 'seed', 'mnemonic', 'wallet'];
  const foundParams: string[] = [];
  parsed.searchParams.forEach((_val, key) => {
    if (suspiciousParams.some((sp) => key.toLowerCase().includes(sp))) {
      foundParams.push(key);
    }
  });
  if (foundParams.length > 0) {
    evidence.push({
      id: 'url_sensitive_params',
      category: 'technical',
      severity: 'medium',
      weight: 15,
      descriptionEn: `URL parameters reference sensitive credentials (${foundParams.join(', ')}).`,
      descriptionKm: `ប៉ារ៉ាម៉ែត្រ URL មានពាក្យទាក់ទងនឹងព័ត៌មានសម្ងាត់ (${foundParams.join(', ')})។`,
    });
  }

  // Dangerous executable / archive download in path
  if (DANGEROUS_DOWNLOAD_EXTS.some((ext) => parsed.pathname.toLowerCase().endsWith(ext))) {
    evidence.push({
      id: 'url_dangerous_download',
      category: 'technical',
      severity: 'high',
      weight: 26,
      descriptionEn: 'URL points directly to an executable or installer file download.',
      descriptionKm: 'តំណភ្ជាប់នាំទៅរកការទាញយកឯកសារកម្មវិធីដំឡើង ឬឯកសារដែលអាចដំណើរការដោយផ្ទាល់។',
    });
  }

  // Phishing keyword combinations in path
  const pathKeywords = ['verify', 'suspend', 'unlock', 'kyc', 'claim-reward', 'airdrop', 'urgent-login'];
  const matchedPathKw = pathKeywords.filter((kw) => fullUrl.includes(kw));
  if (matchedPathKw.length >= 1) {
    evidence.push({
      id: 'url_phishing_path_keywords',
      category: 'content',
      severity: 'low',
      weight: 8,
      descriptionEn: `URL path contains common phishing lure terms (${matchedPathKw.join(', ')}).`,
      descriptionKm: `ផ្លូវ URL មានពាក្យអូសទាញដែលឧស្សាហ៍ឃើញក្នុង Phishing (${matchedPathKw.join(', ')})។`,
    });
  }

  return evidence;
}

export function extractUrlsFromText(text: string): string[] {
  const regex = /\bhttps?:\/\/[^\s<>"')\]]+/gi;
  const matches = text.match(regex) ?? [];
  const unique = Array.from(new Set(matches.map((m) => m.replace(/[.,;!?]+$/, ''))));
  return unique.slice(0, 15);
}
