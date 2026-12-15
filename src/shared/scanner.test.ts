import test from 'node:test';
import assert from 'node:assert/strict';
import {
  isPrivateOrReservedIp,
  validateSafeHttpUrl,
  analyzeUrlHeuristics,
} from './urlAnalyzer';
import { analyzeMessageHeuristics } from './messageAnalyzer';
import { calculateEvidenceRiskScore, mapScoreToRiskLevel } from './riskEngine';
import {
  buildContentDispositionHeader,
  decodeMultipartFilename,
  generateInternalSafeFilename,
} from './filenameUtils';
import { formatTextReport, TRANSLATIONS } from './i18n';
import {
  MAX_UPLOAD_SIZE_BYTES,
  formatFileSize,
  getReadableFileType,
  validateSelectedFile,
} from './fileValidation';

test('SSRF protection blocks private, loopback, and metadata IPs', () => {
  assert.equal(isPrivateOrReservedIp('127.0.0.1'), true);
  assert.equal(isPrivateOrReservedIp('10.0.1.5'), true);
  assert.equal(isPrivateOrReservedIp('172.16.0.1'), true);
  assert.equal(isPrivateOrReservedIp('192.168.1.1'), true);
  assert.equal(isPrivateOrReservedIp('169.254.169.254'), true);
  assert.equal(isPrivateOrReservedIp('::1'), true);
  assert.equal(isPrivateOrReservedIp('::ffff:127.0.0.1'), true);
  assert.equal(isPrivateOrReservedIp('8.8.8.8'), false);
  assert.equal(isPrivateOrReservedIp('1.1.1.1'), false);
});

test('URL validator rejects non-HTTP schemes, empty strings, and localhost', () => {
  assert.equal(validateSafeHttpUrl('').valid, false);
  assert.equal(validateSafeHttpUrl('   ').valid, false);
  assert.equal(validateSafeHttpUrl('javascript:alert(1)').valid, false);
  assert.equal(validateSafeHttpUrl('file:///etc/passwd').valid, false);
  assert.equal(validateSafeHttpUrl('http://localhost:3000').valid, false);
  assert.equal(validateSafeHttpUrl('http://169.254.169.254/latest/meta-data').valid, false);
  const ok = validateSafeHttpUrl('https://ababank.com');
  assert.equal(ok.valid, true);
  assert.equal(ok.normalizedUrl, 'https://ababank.com/');
});

test('URL heuristics flag typosquatting and suspicious TLDs without flagging legitimate domain', () => {
  const legit = validateSafeHttpUrl('https://ababank.com')!;
  assert.equal(analyzeUrlHeuristics(legit.parsed!).length, 0);

  const phish = validateSafeHttpUrl('http://paypa1-verify.tk/login?otp=1')!;
  const findings = analyzeUrlHeuristics(phish.parsed!);
  assert.ok(findings.some((f) => f.id === 'url_brand_impersonation'));
  assert.ok(findings.some((f) => f.id === 'url_suspicious_tld'));
  assert.ok(findings.some((f) => f.id === 'url_insecure_http'));
  assert.ok(findings.some((f) => f.id === 'url_sensitive_params'));
});

test('Message analyzer detects English and Khmer scam patterns without false-flagging benign text', () => {
  const benign = analyzeMessageHeuristics('Hi team, let us meet at 3pm tomorrow for lunch.');
  assert.equal(benign.evidence.length, 0);

  const scamEn = analyzeMessageHeuristics(
    'URGENT: Your ABA Bank account is suspended. Send OTP code now at https://aba-verify.tk'
  );
  assert.ok(scamEn.evidence.some((e) => e.id === 'msg_otp_password_request'));
  assert.ok(scamEn.evidence.some((e) => e.id === 'msg_urgency_suspension'));
  assert.equal(scamEn.extractedUrls[0], 'https://aba-verify.tk');

  const scamKm = analyzeMessageHeuristics(
    'អបអរសាទរ! អ្នកបានឈ្នះរង្វាន់ ៥០០០ ដុល្លារ សូមផ្ញើ លេខកូដ OTP ឥឡូវនេះ'
  );
  assert.ok(scamKm.evidence.some((e) => e.id === 'msg_fake_prize_giveaway'));
  assert.ok(scamKm.evidence.some((e) => e.id === 'msg_otp_password_request'));
});

test('Risk engine deduplicates evidence, forces INCONCLUSIVE even with limitation notes, and maps brackets accurately', () => {
  assert.equal(mapScoreToRiskLevel(0), 'LOW');
  assert.equal(mapScoreToRiskLevel(20), 'LOW');
  assert.equal(mapScoreToRiskLevel(21), 'POTENTIALLY_SUSPICIOUS');
  assert.equal(mapScoreToRiskLevel(55), 'MEDIUM');
  assert.equal(mapScoreToRiskLevel(75), 'HIGH');
  assert.equal(mapScoreToRiskLevel(92), 'CRITICAL');

  const inconclusive = calculateEvidenceRiskScore({
    evidence: [
      {
        id: 'lim_note',
        category: 'limitation',
        severity: 'info',
        weight: 0,
        descriptionEn: 'Service unavailable',
        descriptionKm: 'សេវាមិនអាចប្រើបាន',
      },
    ],
    threatIntel: [
      { source: 'VirusTotal', verdict: 'unavailable', details: 'Unavailable', checkedAt: '2026-01-01T00:00:00Z' },
    ],
    hasSufficientInspectionData: false,
  });
  assert.equal(inconclusive.detectionStatus, 'INCONCLUSIVE');
  assert.equal(inconclusive.riskLevel, 'INCONCLUSIVE');

  const dedup = calculateEvidenceRiskScore({
    evidence: [
      { id: 'dup', category: 'technical', severity: 'medium', weight: 20, descriptionEn: 'A', descriptionKm: 'A' },
      { id: 'dup', category: 'technical', severity: 'medium', weight: 20, descriptionEn: 'A', descriptionKm: 'A' },
    ],
    threatIntel: [
      { source: 'VirusTotal', verdict: 'malicious', details: '3 engines', checkedAt: '2026-01-01T00:00:00Z' },
      { source: 'URLhaus', verdict: 'clean', details: 'Not listed', checkedAt: '2026-01-01T00:00:00Z' },
    ],
    hasSufficientInspectionData: true,
  });
  assert.equal(dedup.scoreBreakdown.technicalPoints, 20);
  assert.equal(dedup.scoreBreakdown.threatIntelPoints, 68);
  assert.equal(dedup.riskScore, 88);
  assert.equal(dedup.detectionStatus, 'CONFIRMED_MALICIOUS');
  assert.equal(dedup.hasConflictingIntel, true);
});

test('Khmer UTF-8 filename decoding recovers Latin-1 mangled headers and preserves native Unicode', () => {
  const testFilenames = [
    'សៀវភៅស្រាវជ្រាវ.pdf',
    'ឯកសារសិក្សា.docx',
    'របាយការណ៍ប្រចាំឆ្នាំ ២០២៦.pdf',
    'សៀវភៅស្រាវជ្រាវ (2).pdf',
    'Security Report.pdf',
  ];

  for (const name of testFilenames) {
    assert.equal(decodeMultipartFilename(name), name);

    const mangledByLatin1 = Buffer.from(name, 'utf8').toString('latin1');
    assert.equal(decodeMultipartFilename(mangledByLatin1), name);

    const internalId = generateInternalSafeFilename(name, 'SG_TEST1');
    assert.match(internalId, /^internal_SG_TEST1\.[a-z0-9]+$/);

    const cd = buildContentDispositionHeader(name, 'attachment');
    assert.ok(cd.includes("filename*=UTF-8''"));
    const encodedPart = cd.split("filename*=UTF-8''")[1];
    assert.equal(decodeURIComponent(encodedPart), name);
  }
});

test('Branding, bilingual reports, and Unavailable verdict localization work accurately', () => {
  assert.equal(TRANSLATIONS.en.brandName, 'Ching Jang Detection');
  assert.equal(TRANSLATIONS.km.brandName, 'Ching Jang Detection');
  assert.equal(TRANSLATIONS.en.apiStatuses.Unavailable, 'Unavailable');
  assert.equal(TRANSLATIONS.km.apiStatuses.Unavailable, 'មិនអាចប្រើបាន');
  assert.equal(TRANSLATIONS.en.verdictLabels.unavailable, 'Unavailable');
  assert.equal(TRANSLATIONS.km.verdictLabels.unavailable, 'មិនអាចប្រើបាន');

  const textKm = formatTextReport(
    {
      scanId: 'SG_KH1',
      scanType: 'document',
      target: 'សៀវភៅស្រាវជ្រាវ (2).pdf',
      detectionStatus: 'NO_THREAT_DETECTED',
      riskScore: 0,
      riskLevel: 'LOW',
      evidence: [],
      threatIntel: [
        {
          source: 'VirusTotal',
          verdict: 'unavailable',
          details: 'VIRUSTOTAL_API_KEY is not configured.',
          checkedAt: '2026-12-11T00:00:00.000Z',
        },
      ],
      scoreBreakdown: {
        threatIntelPoints: 0,
        technicalPoints: 0,
        contentPoints: 0,
        aiPoints: 0,
        totalBeforeCap: 0,
      },
      scoreExplanationEn: 'Score 0/100',
      scoreExplanationKm: 'ពិន្ទុ 0/100',
      recommendationEn: 'Safe',
      recommendationKm: 'អនុសាសន៍',
      limitationsEn: 'Static only',
      limitationsKm: 'ដែនកំណត់',
      fileInfo: {
        originalFilename: 'សៀវភៅស្រាវជ្រាវ (2).pdf',
        internalFileId: 'internal_SG_KH1.pdf',
        fileSizeBytes: 2048,
        mimeType: 'application/pdf',
      },
      scannedAt: '2026-12-11T00:00:00.000Z',
    },
    'km'
  );

  assert.ok(textKm.includes('CHING JANG DETECTION – របាយការណ៍ស្កេន'));
  assert.ok(textKm.includes('ឯកសារ៖ សៀវភៅស្រាវជ្រាវ (2).pdf'));
  assert.ok(!textKm.includes('ScamGuard'));
});

function collectStringLeaves(node: unknown, prefix = ''): Array<[string, string]> {
  if (typeof node === 'string') {
    return [[prefix, node]];
  }
  if (Array.isArray(node)) {
    return node.flatMap((item, idx) => collectStringLeaves(item, `${prefix}[${idx}]`));
  }
  if (node && typeof node === 'object') {
    return Object.entries(node as Record<string, unknown>).flatMap(([k, v]) =>
      collectStringLeaves(v, prefix ? `${prefix}.${k}` : k)
    );
  }
  return [];
}

test('Admin Dashboard & Auth translations have full EN/KM key parity and no Google Sign-In strings', () => {
  const enLeaves = collectStringLeaves(TRANSLATIONS.en);
  const kmLeaves = collectStringLeaves(TRANSLATIONS.km);

  const enKeys = enLeaves.map(([k]) => k);
  const kmKeys = kmLeaves.map(([k]) => k);
  assert.deepEqual(enKeys, kmKeys);

  for (const [key, val] of [...enLeaves, ...kmLeaves]) {
    assert.ok(val.trim().length > 0, `Translation value for "${key}" must not be empty`);
    if (!key.startsWith('aboutSections')) {
      assert.doesNotMatch(val, /sign in with google/i);
      assert.doesNotMatch(val, /ចូលប្រើដោយ Google/i);
    }
  }

  assert.equal(TRANSLATIONS.km.admin.dashboardHeading, 'ផ្ទាំងគ្រប់គ្រង');
  assert.equal(TRANSLATIONS.km.admin.tabs.overview, 'ទិដ្ឋភាពទូទៅ');
  assert.equal(TRANSLATIONS.km.admin.tabs.users, 'អ្នកប្រើប្រាស់');
  assert.equal(TRANSLATIONS.km.admin.tabs.reports, 'របាយការណ៍');
  assert.equal(TRANSLATIONS.km.admin.tabs.settings, 'ការកំណត់');
  assert.equal(TRANSLATIONS.km.admin.logoutLabel, 'ចាកចេញ');
  assert.equal(TRANSLATIONS.km.admin.kpi.totalUsers, 'ចំនួនអ្នកប្រើប្រាស់សរុប');
  assert.equal(
    TRANSLATIONS.km.dragDropInstructionKm,
    'អូស និងទម្លាក់ឯកសារនៅទីនេះ ឬចុចដើម្បីជ្រើសរើសឯកសារ'
  );
  assert.equal(
    TRANSLATIONS.en.dragDropInstructionKm,
    'អូស និងទម្លាក់ឯកសារនៅទីនេះ ឬចុចដើម្បីជ្រើសរើសឯកសារ'
  );
});

test('Drag & Drop file validation enforces supported formats, 10MB max size, and Khmer error messages', () => {
  const validDocTypes = [
    'សៀវភៅស្រាវជ្រាវ.pdf',
    'report.doc',
    'ឯកសារ.docx',
    'notes.txt',
    'photo.jpg',
    'scan.JPEG',
    'screenshot.png',
  ];

  for (const name of validDocTypes) {
    const res = validateSelectedFile({ name, size: 2048 }, 'document', 'km');
    assert.equal(res.valid, true, `Expected ${name} to be valid in document mode`);
  }

  // Image and QR modes accept only JPG, JPEG, PNG
  assert.equal(validateSelectedFile({ name: 'qr.png', size: 1024 }, 'qr', 'km').valid, true);
  assert.equal(validateSelectedFile({ name: 'img.jpeg', size: 1024 }, 'image', 'en').valid, true);
  const pdfInImageMode = validateSelectedFile({ name: 'doc.pdf', size: 1024 }, 'image', 'en');
  assert.equal(pdfInImageMode.valid, false);
  assert.match(pdfInImageMode.errorMessage ?? '', /ប្រភេទឯកសារមិនត្រូវបានគាំទ្រ/);

  // Unsupported format yields clear Khmer error message in both languages
  for (const lang of ['en', 'km'] as const) {
    const badExt = validateSelectedFile({ name: 'payload.exe', size: 1024 }, 'document', lang);
    assert.equal(badExt.valid, false);
    assert.match(badExt.errorMessage ?? '', /ប្រភេទឯកសារមិនត្រូវបានគាំទ្រ/);

    const oversized = validateSelectedFile(
      { name: 'huge.pdf', size: MAX_UPLOAD_SIZE_BYTES + 1 },
      'document',
      lang
    );
    assert.equal(oversized.valid, false);
    assert.match(oversized.errorMessage ?? '', /10 MB/);

    const empty = validateSelectedFile({ name: 'empty.txt', size: 0 }, 'document', lang);
    assert.equal(empty.valid, false);
    assert.match(empty.errorMessage ?? '', /ទទេ/);
  }

  // Exact 10 MB boundary is valid
  assert.equal(
    validateSelectedFile({ name: 'max.pdf', size: MAX_UPLOAD_SIZE_BYTES }, 'document', 'km').valid,
    true
  );

  // Readable formatting checks
  assert.equal(formatFileSize(0), '0 B');
  assert.equal(formatFileSize(512), '512 B');
  assert.equal(formatFileSize(2048), '2 KB');
  assert.equal(formatFileSize(2.5 * 1024 * 1024), '2.5 MB');
  assert.equal(
    getReadableFileType({ name: 'សៀវភៅ.pdf', size: 100, type: 'application/pdf' }),
    'PDF (application/pdf)'
  );
  assert.equal(getReadableFileType({ name: 'notes.txt', size: 100 }), 'TXT');
});

