import type {
  ApiServiceTelemetry,
  Language,
  ScanReport,
  ScanType,
} from '../src/shared/types';
import { TRANSLATIONS } from '../src/shared/i18n';
import type { MonthlyReportStats, StoredBotScan, StoredBotUser } from './telegramStore';

const TELEGRAM_SAFE_MAX_LENGTH = 3900;

export function escapeTelegramHtml(raw: string): string {
  return String(raw ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

export function truncateTelegramHtml(html: string, maxLen = TELEGRAM_SAFE_MAX_LENGTH): string {
  if (html.length <= maxLen) return html;

  const suffix = '\n\n<i>… (សារត្រូវបានកាត់បន្ថយដើម្បីសមនឹងទំហំ Telegram)</i>';
  const budget = Math.max(200, maxLen - suffix.length - 64);
  let cut = html.slice(0, budget);

  const lastNewline = cut.lastIndexOf('\n');
  if (lastNewline > budget * 0.6) {
    cut = cut.slice(0, lastNewline);
  }

  // Remove trailing partial tag or partial HTML entity
  cut = cut.replace(/<[^>]*$/, '').replace(/&[a-zA-Z0-9#]*$/, '');

  // Close any open supported HTML tags in LIFO order
  const openStack: string[] = [];
  const tagRegex = /<\/?([a-zA-Z0-9]+)(?:\s[^>]*)?>/g;
  let match: RegExpExecArray | null;
  while ((match = tagRegex.exec(cut)) !== null) {
    const full = match[0];
    const tagName = match[1].toLowerCase();
    if (!['b', 'i', 'code', 'pre', 'blockquote'].includes(tagName)) continue;
    if (full.startsWith('</')) {
      const idx = openStack.lastIndexOf(tagName);
      if (idx !== -1) openStack.splice(idx, 1);
    } else {
      openStack.push(tagName);
    }
  }

  let closers = '';
  for (let i = openStack.length - 1; i >= 0; i -= 1) {
    closers += `</${openStack[i]}>`;
  }

  return `${cut}${closers}${suffix}`;
}

function getScanTypeEmoji(scanType: ScanType): string {
  switch (scanType) {
    case 'document':
      return '📎';
    case 'url':
      return '🔗';
    case 'message':
      return '💬';
    case 'image':
      return '🖼️';
    case 'qr':
      return '📱';
    default:
      return '🔎';
  }
}

function getTargetHeading(scanType: ScanType, lang: Language): string {
  if (lang === 'km') {
    switch (scanType) {
      case 'document':
        return '📎 <b>ឯកសារដែលបានពិនិត្យ:</b>';
      case 'image':
        return '🖼️ <b>រូបភាពដែលបានពិនិត្យ:</b>';
      case 'qr':
        return '📱 <b>កូដ QR ដែលបានពិនិត្យ:</b>';
      case 'url':
        return '🔗 <b>លីង/URL ដែលបានពិនិត្យ:</b>';
      case 'message':
        return '💬 <b>សារដែលបានពិនិត្យ:</b>';
    }
  }
  switch (scanType) {
    case 'document':
      return '📎 <b>Scanned File:</b>';
    case 'image':
      return '🖼️ <b>Scanned Image:</b>';
    case 'qr':
      return '📱 <b>Scanned QR Code:</b>';
    case 'url':
      return '🔗 <b>Scanned URL:</b>';
    case 'message':
      return '💬 <b>Scanned Message:</b>';
  }
}

type VerdictTier = 'dangerous' | 'suspicious' | 'inconclusive' | 'safe';

function classifyVerdictTier(report: ScanReport): VerdictTier {
  if (report.detectionStatus === 'CONFIRMED_MALICIOUS' || report.riskScore >= 61) {
    return 'dangerous';
  }
  if (report.detectionStatus === 'SUSPICIOUS' || report.riskScore >= 21) {
    return 'suspicious';
  }
  if (report.detectionStatus === 'INCONCLUSIVE' || report.detectionStatus === 'UNKNOWN') {
    return 'inconclusive';
  }
  return 'safe';
}

function formatHeadline(tier: VerdictTier, scanType: ScanType, lang: Language): string {
  if (lang === 'km') {
    const noun =
      scanType === 'document'
        ? 'ឯកសារនេះ'
        : scanType === 'image'
          ? 'រូបភាពនេះ'
          : scanType === 'qr'
            ? 'កូដ QR នេះ'
            : scanType === 'url'
              ? 'លីងនេះ'
              : 'សារនេះ';
    switch (tier) {
      case 'dangerous':
        return `🔴 <b>គ្រោះថ្នាក់ - សូមកុំបើក${noun}!</b>`;
      case 'suspicious':
        return `🟠 <b>គួរឱ្យសង្ស័យ - សូមប្រុងប្រយ័ត្នចំពោះ${noun}!</b>`;
      case 'inconclusive':
        return `⚠️ <b>មិនអាចសន្និដ្ឋានបានពេញលេញ - សូមប្រុងប្រយ័ត្ន</b>`;
      case 'safe':
        return `🟢 <b>មិនមានបញ្ហា - មិនទាន់រកឃើញការគំរាមកំហែង</b>`;
    }
  }

  const nounEn =
    scanType === 'document'
      ? 'this file'
      : scanType === 'image'
        ? 'this image'
        : scanType === 'qr'
          ? 'this QR code'
          : scanType === 'url'
            ? 'this URL'
            : 'this message';

  switch (tier) {
    case 'dangerous':
      return `🔴 <b>DANGEROUS - Do NOT open ${nounEn}!</b>`;
    case 'suspicious':
      return `🟠 <b>SUSPICIOUS - Proceed with caution on ${nounEn}</b>`;
    case 'inconclusive':
      return `⚠️ <b>INCONCLUSIVE - Verification Incomplete</b>`;
    case 'safe':
      return `🟢 <b>NO THREAT DETECTED - Appears Clean</b>`;
  }
}

function formatVerdictParagraph(tier: VerdictTier, scanType: ScanType, lang: Language): string {
  const isFile = scanType === 'document' || scanType === 'image' || scanType === 'qr';
  if (lang === 'km') {
    switch (tier) {
      case 'dangerous':
        return isFile
          ? 'ឯកសារនេះត្រូវបានរកឃើញថាមានហានិភ័យខ្ពស់ ឬអាចជាមេរោគ។ វាអាចបង្កគ្រោះថ្នាក់ដល់ប្រព័ន្ធ ឬព័ត៌មានផ្ទាល់ខ្លួនរបស់អ្នក។'
          : 'គោលដៅនេះត្រូវបានរកឃើញថាមានហានិភ័យខ្ពស់ ឬជាសកម្មភាពបោកប្រាស់/Phishing។ វាអាចលួចព័ត៌មានសម្ងាត់ ឬលុយរបស់អ្នក។';
      case 'suspicious':
        return 'រកឃើញសញ្ញាគួរឱ្យសង្ស័យមួយចំនួន។ កុំទាន់ផ្តល់ព័ត៌មានផ្ទាល់ខ្លួន លេខកូដ OTP ឬធ្វើការទូទាត់ប្រាក់មុនពេលផ្ទៀងផ្ទាត់។';
      case 'inconclusive':
        return 'ប្រភពត្រួតពិនិត្យខាងក្រៅ ឬការវិភាគខ្លឹមសារមិនអាចបញ្ចប់ការផ្ទៀងផ្ទាត់បានពេញលេញទេ។ កុំចាត់ទុកលទ្ធផលនេះថាមានសុវត្ថិភាព 100% ឡើយ។';
      case 'safe':
        return 'មិនទាន់រកឃើញការគំរាមកំហែងដែលបានបញ្ជាក់នៅក្នុងប្រភពត្រួតពិនិត្យទេ ប៉ុន្តែសូមផ្ទៀងផ្ទាត់ប្រភពដើមជានិច្ចមុនពេលបញ្ចូលទិន្នន័យសំខាន់។';
    }
  }

  switch (tier) {
    case 'dangerous':
      return isFile
        ? 'This file exhibits high-risk indicators or malicious threats. It could compromise your device or personal information.'
        : 'This target shows high-risk phishing or scam indicators and may steal credentials or funds.';
    case 'suspicious':
      return 'Suspicious indicators were observed. Do not enter passwords, share OTP codes, or transfer funds without independent verification.';
    case 'inconclusive':
      return 'External intelligence or content inspection could not finish full verification. Do not assume this target is verified safe.';
    case 'safe':
      return 'No confirmed threats were found across checked sources, though always verify sender identity before submitting sensitive data.';
  }
}

function formatActionBullets(tier: VerdictTier, scanType: ScanType, lang: Language): string[] {
  const isFile = scanType === 'document' || scanType === 'image' || scanType === 'qr';
  if (lang === 'km') {
    if (tier === 'dangerous') {
      return isFile
        ? [
            '• កុំបើក ឬដំណើរការឯកសារនេះ។',
            '• លុបឯកសារនេះ ប្រសិនបើបានបញ្ជាក់ថាមានមេរោគ។',
            '• ប្រសិនបើបានបើករួច សូមផ្តាច់អ៊ីនធឺណិត និងស្កេនឧបករណ៍របស់អ្នក។',
          ]
        : [
            '• កុំចុចបើកតំណភ្ជាប់ ឬបញ្ចូលពាក្យសម្ងាត់/លេខកូដ OTP ឡើយ។',
            '• ប្លុកអ្នកផ្ញើ និងរាយការណ៍សារបោកប្រាស់នេះ។',
            '• ប្រសិនបើបានបញ្ចូលព័ត៌មានរួច សូមប្តូរពាក្យសម្ងាត់ និងទាក់ទងធនាគារភ្លាមៗ។',
          ];
    }
    if (tier === 'suspicious') {
      return [
        '• ផ្ទៀងផ្ទាត់ឈ្មោះក្រុមហ៊ុន ឬធនាគារតាមគេហទំព័រ/កម្មវិធីផ្លូវការដោយផ្ទាល់។',
        '• កុំផ្ញើលេខកូដ OTP ពាក្យសម្ងាត់ ឬផ្ទេរប្រាក់ជាដាច់ខាត។',
        '• លុបចោល ប្រសិនបើអ្នកមិនស្គាល់ប្រភពអ្នកផ្ញើច្បាស់លាស់។',
      ];
    }
    if (tier === 'inconclusive') {
      return [
        '• សូមប្រើប្រាស់ដោយប្រុងប្រយ័ត្ន និងផ្ទៀងផ្ទាត់តាមប្រភពផ្លូវការមុនពេលបើក។',
        '• ផ្ញើតំណភ្ជាប់ ឬអត្ថបទបន្ថែមមកស្កេនម្តងទៀត ប្រសិនបើចាំបាច់។',
      ];
    }
    return [
      '• នៅតែប្រុងប្រយ័ត្នចំពោះឯកសារ ឬលីងពីជនមិនស្គាល់មុខ។',
      '• ពិនិត្យឈ្មោះដែនឱ្យបានត្រឹមត្រូវមុនពេលចូលគណនី ឬទូទាត់ប្រាក់។',
    ];
  }

  if (tier === 'dangerous') {
    return isFile
      ? [
          '• Do NOT open or execute this file.',
          '• Delete this file immediately if confirmed malicious.',
          '• If already opened, disconnect from the internet and run a device antivirus scan.',
        ]
      : [
          '• Do NOT open the link or enter any passwords, PINs, or OTP codes.',
          '• Block the sender and report the phishing/scam attempt.',
          '• If you already submitted details, change passwords and contact your bank immediately.',
        ];
  }
  if (tier === 'suspicious') {
    return [
      '• Verify the organization directly through official apps or phone numbers.',
      '• Never share OTP codes, passwords, or make advance payments.',
      '• Ignore or delete if the sender is unknown or urgent pressure is used.',
    ];
  }
  if (tier === 'inconclusive') {
    return [
      '• Treat this target with caution until verified through official channels.',
      '• Avoid entering sensitive credentials or payment details.',
    ];
  }
  return [
    '• Remain cautious with unsolicited links or attachments.',
    '• Always double-check the exact domain before signing in or paying.',
  ];
}

export function formatScanReportTelegramHtml(
  report: ScanReport,
  lang: Language,
  username: string
): string {
  const t = TRANSLATIONS[lang];
  const tier = classifyVerdictTier(report);
  const displayTarget = report.fileInfo?.originalFilename || report.target;
  const safeTarget = escapeTelegramHtml(displayTarget);
  const safeUser = escapeTelegramHtml(username || 'Komnot User');

  // Detection reasons (excluding purely informational limitation lines unless no other evidence)
  const primaryEvidence = report.evidence.filter((e) => e.category !== 'limitation');
  const evidenceToDisplay = primaryEvidence.length > 0 ? primaryEvidence : report.evidence;

  const reasonLines =
    evidenceToDisplay.length > 0
      ? evidenceToDisplay.slice(0, 6).map((item) => {
          const text = lang === 'km' ? item.descriptionKm : item.descriptionEn;
          const weightSuffix = item.weight > 0 ? ` (+${item.weight})` : '';
          return `• ${escapeTelegramHtml(text)}${weightSuffix}`;
        })
      : [
          lang === 'km'
            ? '• មិនមានសញ្ញាហានិភ័យជាក់លាក់ត្រូវបានរកឃើញក្នុងការត្រួតពិនិត្យនេះទេ។'
            : '• No suspicious indicators were triggered during inspection.',
        ];

  // Analysis & Threat Intelligence lines
  const analysisSummary =
    lang === 'km'
      ? report.aiSummaryKm || report.scoreExplanationKm
      : report.aiSummaryEn || report.scoreExplanationEn;

  const tiStatusLines = report.threatIntel.map((ti) => {
    const verdictLabel = t.verdictLabels[ti.verdict] || ti.verdict;
    const icon =
      ti.verdict === 'malicious'
        ? '🔴'
        : ti.verdict === 'suspicious'
          ? '🟠'
          : ti.verdict === 'clean'
            ? '🟢'
            : '⚠️';
    const detailNote =
      ti.verdict === 'unavailable' || ti.verdict === 'not_checked'
        ? lang === 'km'
          ? 'មិនអាចប្រើបាន'
          : 'Unavailable'
        : verdictLabel;
    return `• ${icon} ${escapeTelegramHtml(ti.source)}: <b>${escapeTelegramHtml(detailNote)}</b>`;
  });

  const actionBullets = formatActionBullets(tier, report.scanType, lang);

  if (lang === 'km') {
    const sections = [
      formatHeadline(tier, report.scanType, 'km'),
      '',
      getTargetHeading(report.scanType, 'km'),
      `<blockquote>${safeTarget}</blockquote>`,
      '',
      `📊 <b>ពិន្ទុហានិភ័យ:</b> ${report.riskScore}/100 (${escapeTelegramHtml(t.riskLevels[report.riskLevel])})`,
      '',
      `⚠️ <b>មូលហេតុ:</b>`,
      ...reasonLines,
      '',
      `🔍 <b>ការវិភាគ:</b>`,
      escapeTelegramHtml(analysisSummary),
      ...(tiStatusLines.length > 0 ? ['', ...tiStatusLines] : []),
      '',
      tier === 'dangerous'
        ? `🚨 <b>សេចក្តីសម្រេច:</b>`
        : tier === 'suspicious' || tier === 'inconclusive'
          ? `⚠️ <b>សេចក្តីសម្រេច:</b>`
          : `🛡️ <b>សេចក្តីសម្រេច:</b>`,
      escapeTelegramHtml(formatVerdictParagraph(tier, report.scanType, 'km')),
      '',
      `🛠️ <b>អ្វីដែលត្រូវធ្វើបន្ទាប់:</b>`,
      ...actionBullets,
      '',
      `👤 <b>ឈ្មោះអ្នកប្រើ:</b> ${safeUser}`,
      `🆔 <b>លេខសម្គាល់ស្កេន:</b> <code>${escapeTelegramHtml(report.scanId)}</code>`,
    ];
    return truncateTelegramHtml(sections.join('\n'));
  }

  const sectionsEn = [
    formatHeadline(tier, report.scanType, 'en'),
    '',
    getTargetHeading(report.scanType, 'en'),
    `<blockquote>${safeTarget}</blockquote>`,
    '',
    `📊 <b>Risk Score:</b> ${report.riskScore}/100 (${escapeTelegramHtml(t.riskLevels[report.riskLevel])})`,
    '',
    `⚠️ <b>Detection Reasons:</b>`,
    ...reasonLines,
    '',
    `🔍 <b>Analysis:</b>`,
    escapeTelegramHtml(analysisSummary),
    ...(tiStatusLines.length > 0 ? ['', ...tiStatusLines] : []),
    '',
    tier === 'dangerous'
      ? `🚨 <b>Verdict:</b>`
      : tier === 'suspicious' || tier === 'inconclusive'
        ? `⚠️ <b>Verdict:</b>`
        : `🛡️ <b>Verdict:</b>`,
    escapeTelegramHtml(formatVerdictParagraph(tier, report.scanType, 'en')),
    '',
    `🛠️ <b>What to Do Next:</b>`,
    ...actionBullets,
    '',
    `👤 <b>User:</b> ${safeUser}`,
    `🆔 <b>Scan ID:</b> <code>${escapeTelegramHtml(report.scanId)}</code>`,
  ];

  return truncateTelegramHtml(sectionsEn.join('\n'));
}

export function formatMonthlyReportTelegramHtml(
  stats: MonthlyReportStats,
  lang: Language
): string {
  if (lang === 'km') {
    const lines = [
      `🛡️ <b>របាយការណ៍ការពារប្រចាំខែ ${escapeTelegramHtml(stats.monthLabelKm)}</b>`,
      '',
      `📋 <b>ស្ថិតិការពាររបស់អ្នកក្នុងខែកន្លងទៅ:</b>`,
      '',
      `• 🔎 ការពិនិត្យសរុប៖ <b>${stats.totalScans}</b>`,
      `• 📎 ឯកសារដែលបានស្កេន៖ <b>${stats.filesCount}</b>`,
      `• 🔗 លីង/URL ដែលបានពិនិត្យ៖ <b>${stats.urlsCount}</b>`,
      `• 💬 សារដែលបានពិនិត្យ៖ <b>${stats.messagesCount}</b>`,
      '',
      `⚠️ <b>ការគំរាមកំហែងដែលរកឃើញ៖ ${stats.totalThreats}</b>`,
      '',
      `• 🔴 គ្រោះថ្នាក់/ស្កេម៖ <b>${stats.dangerousCount}</b>`,
      `• 🟠 គួរឱ្យសង្ស័យ៖ <b>${stats.suspiciousCount}</b>`,
      `• 🟢 មិនមានបញ្ហា៖ <b>${stats.safeCount}</b>`,
      `• 🔺 ពិន្ទុហានិភ័យខ្ពស់បំផុត៖ <b>${stats.highestScore}/100</b>`,
      '',
      `✅ <b>ស្ថានភាពការពារ:</b>`,
      `ខ្ញុំបានព្រមានអ្នកអំពី <b>${stats.warnedCount}</b> ករណីដែលអាចបង្កគ្រោះថ្នាក់។`,
      '',
      `💚 សូមអរគុណដែលបានប្រើ <b>Komnot</b>។`,
      '',
      `បន្តផ្ញើឯកសារ លីង ឬសារដែលគួរឱ្យសង្ស័យមកខ្ញុំបានគ្រប់ពេល។`,
      '',
      `💡 ប្រើ <code>/report</code> ដើម្បីមើលរបាយការណ៍នេះម្ដងទៀត។`,
    ];
    return truncateTelegramHtml(lines.join('\n'));
  }

  const linesEn = [
    `🛡️ <b>Monthly Security Report — ${escapeTelegramHtml(stats.monthLabelEn)}</b>`,
    '',
    `📋 <b>Your Protection Statistics This Month:</b>`,
    '',
    `• 🔎 Total Scans: <b>${stats.totalScans}</b>`,
    `• 📎 Files & QR Scanned: <b>${stats.filesCount}</b>`,
    `• 🔗 URLs Checked: <b>${stats.urlsCount}</b>`,
    `• 💬 Messages Checked: <b>${stats.messagesCount}</b>`,
    '',
    `⚠️ <b>Threats Detected: ${stats.totalThreats}</b>`,
    '',
    `• 🔴 Dangerous / Scam: <b>${stats.dangerousCount}</b>`,
    `• 🟠 Suspicious: <b>${stats.suspiciousCount}</b>`,
    `• 🟢 Safe: <b>${stats.safeCount}</b>`,
    `• 🔺 Highest Risk Score: <b>${stats.highestScore}/100</b>`,
    '',
    `✅ <b>Protection Status:</b>`,
    `I warned you about <b>${stats.warnedCount}</b> potentially dangerous case(s).`,
    '',
    `💚 Thank you for using <b>Komnot</b>.`,
    '',
    `Send any suspicious file, link, or message anytime for instant analysis.`,
    '',
    `💡 Use <code>/report</code> to view this monthly report again.`,
  ];
  return truncateTelegramHtml(linesEn.join('\n'));
}

export function formatStartWelcomeTelegramHtml(username?: string): string {
  const safeUser = username ? escapeTelegramHtml(username) : null;
  const greetingKm = safeUser ? `សួស្តី <b>${safeUser}</b>!` : 'សួស្តី!';
  const greetingEn = safeUser ? `Hello <b>${safeUser}</b>!` : 'Hello!';

  return truncateTelegramHtml(
    [
      `🛡️ <b>Komnot — Ching Jang Detection</b>`,
      `<i>ជំនួយការការពារសន្តិសុខសាយប័រ និងរកឃើញការបោកប្រាស់</i>`,
      '',
      `👋 ${greetingKm}`,
      `ខ្ញុំអាចជួយអ្នកពិនិត្យតំណភ្ជាប់ (URL) ឯកសារ រូបភាព កូដ QR និងសារដែលគួរឱ្យសង្ស័យ ដើម្បីការពារពីការបោកប្រាស់ និងមេរោគ។`,
      '',
      `🛠️ <b>សេវាកម្មដែលអាចប្រើបាន៖</b>`,
      `• 🔗 ស្កេនគេហទំព័រ / លីង Phishing`,
      `• 📎 ស្កេនឯកសារ (PDF, DOCX, DOC, TXT)`,
      `• 🖼️ ស្កេនរូបភាព និងវិក្កយបត្រ (OCR)`,
      `• 📱 ស្កេនកូដ QR ទូទាត់ប្រាក់`,
      `• 💬 ពិនិត្យសារបោកប្រាស់ / OTP Scam`,
      '',
      `🌐 ${greetingEn} Choose your preferred language below / សូមជ្រើសរើសភាសាខាងក្រោម៖`,
    ].join('\n')
  );
}

export function formatMainMenuTelegramHtml(lang: Language, prefixText?: string): string {
  const t = TRANSLATIONS[lang];
  const header =
    lang === 'km'
      ? `🛡️ <b>Komnot · ${escapeTelegramHtml(t.brandName)}</b>\n<i>${escapeTelegramHtml(t.tagline)}</i>\n\n📋 <b>${escapeTelegramHtml(t.menuTitle)}:</b>\nសូមជ្រើសរើសមុខងារខាងក្រោម ឬផ្ញើឯកសារ/លីង/សារមកផ្ទាល់៖`
      : `🛡️ <b>Komnot · ${escapeTelegramHtml(t.brandName)}</b>\n<i>${escapeTelegramHtml(t.tagline)}</i>\n\n📋 <b>${escapeTelegramHtml(t.menuTitle)}:</b>\nSelect an option below or send a file, URL, or message directly:`;

  return truncateTelegramHtml(prefixText ? `${prefixText}\n\n${header}` : header);
}

export function formatHelpTelegramHtml(lang: Language): string {
  if (lang === 'km') {
    return truncateTelegramHtml(
      [
        `🛡️ <b>មគ្គុទ្ទេសក៍ប្រើប្រាស់ Komnot</b>`,
        '',
        `📌 <b>ពាក្យបញ្ជាទាំងអស់៖</b>`,
        `• <code>/start</code> — ចាប់ផ្តើម និងជ្រើសរើសភាសា`,
        `• <code>/scan</code> — បើកម៉ឺនុយស្កេនសុវត្ថិភាព`,
        `• <code>/report</code> — មើលរបាយការណ៍ការពារប្រចាំខែ`,
        `• <code>/history</code> — មើលប្រវត្តិស្កេនថ្មីៗ`,
        `• <code>/settings</code> — ពិនិត្យការកំណត់គណនី និងស្ថានភាព API`,
        `• <code>/language</code> — ប្តូរភាសា (ខ្មែរ / English)`,
        `• <code>/about</code> — អំពីប្រព័ន្ធការពារ`,
        `• <code>/help</code> — បង្ហាញការណែនាំនេះ`,
        '',
        `💡 <b>គន្លឹះរហ័ស៖</b>`,
        `អ្នកអាចផ្ញើ 🔗 លីង, 📎 ឯកសារ, 🖼️ រូបភាព, 📱 កូដ QR ឬ 💬 សារគួរឱ្យសង្ស័យមកក្នុងឆាតនេះភ្លាមៗបានគ្រប់ពេល។`,
      ].join('\n')
    );
  }

  return truncateTelegramHtml(
    [
      `🛡️ <b>Komnot Command Guide</b>`,
      '',
      `📌 <b>Available Commands:</b>`,
      `• <code>/start</code> — Welcome & language selection`,
      `• <code>/scan</code> — Open security scan options`,
      `• <code>/report</code> — View monthly security report`,
      `• <code>/history</code> — View recent scan history`,
      `• <code>/settings</code> — View user settings & API status`,
      `• <code>/language</code> — Switch language (Khmer / English)`,
      `• <code>/about</code> — About Komnot protection`,
      `• <code>/help</code> — Show this command list`,
      '',
      `💡 <b>Quick Tip:</b>`,
      `You can send any 🔗 URL, 📎 document, 🖼️ image, 📱 QR code, or 💬 suspicious message directly in this chat anytime.`,
    ].join('\n')
  );
}

export function formatScanPromptTelegramHtml(
  lang: Language,
  mode: 'all' | 'url' | 'document' | 'image' | 'message' | 'qr'
): string {
  const t = TRANSLATIONS[lang];
  if (lang === 'km') {
    switch (mode) {
      case 'url':
        return `🔗 <b>ស្កេនគេហទំព័រ / លីង URL</b>\n\nសូមផ្ញើតំណភ្ជាប់ដែលអ្នកចង់ពិនិត្យមកឥឡូវនេះ (ឧ. <code>https://example-login.tk</code>)។`;
      case 'message':
        return `💬 <b>ស្កេនសារគួរឱ្យសង្ស័យ</b>\n\nសូមបញ្ជូន ឬបិទភ្ជាប់សារ SMS, Telegram ឬអ៊ីមែលដែលគួរឱ្យសង្ស័យមកខ្ញុំ។`;
      case 'document':
        return `📎 <b>ស្កេនឯកសារ</b>\n\nសូមផ្ទុកឡើងឯកសារ (អតិបរមា 10 MB)\n• ប្រភេទគាំទ្រ៖ <code>PDF, DOC, DOCX, TXT, JPG, PNG</code>`;
      case 'image':
        return `🖼️ <b>ស្កេនរូបភាព / វិក្កយបត្រ</b>\n\nសូមផ្ញើរូបភាព (JPG / PNG) ដើម្បីត្រួតពិនិត្យអក្សរ និងសញ្ញាក្លែងបន្លំ។`;
      case 'qr':
        return `📱 <b>ស្កេនកូដ QR</b>\n\nសូមផ្ញើរូបភាពកូដ QR ឬផ្ញើអត្ថបទដែលបានអានពី QR មកខ្ញុំ។`;
      default:
        return `🔍 <b>មជ្ឈមណ្ឌលស្កេនសន្តិសុខ</b>\n\nសូមជ្រើសរើសប្រភេទស្កេនខាងក្រោម ឬផ្ញើឯកសារ លីង ឬសារមកផ្ទាល់៖`;
    }
  }

  switch (mode) {
    case 'url':
      return `🔗 <b>Scan Website / URL</b>\n\nSend the link you want inspected (e.g. <code>https://example-login.tk</code>).`;
    case 'message':
      return `💬 <b>Scan Suspicious Message</b>\n\n${escapeTelegramHtml(t.messagePlaceholder)}`;
    case 'document':
      return `📎 <b>Scan Document</b>\n\n${escapeTelegramHtml(t.uploadPrompt)}\n• Supported: <code>PDF, DOC, DOCX, TXT, JPG, PNG</code>`;
    case 'image':
      return `🖼️ <b>Scan Image / Receipt</b>\n\nUpload an image (JPG / PNG) to inspect text and fraud indicators.`;
    case 'qr':
      return `📱 <b>Scan QR Code</b>\n\nSend a QR code image or paste its decoded text/URL.`;
    default:
      return `🔍 <b>Security Scan Center</b>\n\nChoose a scan option below or send a file, URL, or message directly:`;
  }
}

export function formatScanningProgressTelegramHtml(lang: Language, targetLabel?: string): string {
  const targetLine = targetLabel
    ? `\n<blockquote>${escapeTelegramHtml(targetLabel.slice(0, 120))}</blockquote>`
    : '';
  if (lang === 'km') {
    return `⏳ <b>កំពុងវិភាគសន្តិសុខ...</b>${targetLine}\n🔍 កំពុងត្រួតពិនិត្យគោលដៅ និងសាកសួរប្រភពចារកម្មគំរាមកំហែង សូមរង់ចាំបន្តិច។`;
  }
  return `⏳ <b>Running Security Scan...</b>${targetLine}\n🔍 Inspecting target and querying threat intelligence sources. Please wait a moment.`;
}

export function formatHistoryTelegramHtml(
  scans: StoredBotScan[],
  lang: Language,
  username: string
): string {
  const safeUser = escapeTelegramHtml(username);
  if (scans.length === 0) {
    return lang === 'km'
      ? `📊 <b>ប្រវត្តិស្កេនសុវត្ថិភាព</b>\n\n👤 <b>ឈ្មោះអ្នកប្រើ:</b> ${safeUser}\n\nℹ️ មិនទាន់មានកំណត់ត្រាស្កេននៅឡើយទេ។ សូមផ្ញើឯកសារ លីង ឬសារដើម្បីចាប់ផ្តើម!`
      : `📊 <b>Scan History</b>\n\n👤 <b>User:</b> ${safeUser}\n\nℹ️ No scans recorded yet. Send a file, URL, or message to begin!`;
  }

  const t = TRANSLATIONS[lang];
  const entries = scans.slice(0, 8).map((item) => {
    const riskIcon =
      item.detectionStatus === 'CONFIRMED_MALICIOUS' || item.riskScore >= 61
        ? '🔴'
        : item.detectionStatus === 'SUSPICIOUS' || item.riskScore >= 21
          ? '🟠'
          : item.detectionStatus === 'INCONCLUSIVE' || item.detectionStatus === 'UNKNOWN'
            ? '⚠️'
            : '🟢';
    const typeIcon = getScanTypeEmoji(item.scanType);
    const shortTarget =
      item.target.length > 52 ? `${item.target.slice(0, 49)}...` : item.target;
    const dateStr = new Date(item.createdAtMs).toLocaleDateString(lang === 'km' ? 'km-KH' : 'en-US');

    return `${riskIcon} ${typeIcon} <b>${escapeTelegramHtml(shortTarget)}</b>\n   📊 <b>${item.riskScore}/100</b> · ${escapeTelegramHtml(t.riskLevels[item.riskLevel])} · <code>${escapeTelegramHtml(dateStr)}</code>`;
  });

  const header =
    lang === 'km'
      ? `📊 <b>ប្រវត្តិស្កេនថ្មីៗ (${scans.length} ករណីចុងក្រោយ)</b>\n👤 <b>ឈ្មោះអ្នកប្រើ:</b> ${safeUser}\n`
      : `📊 <b>Recent Scan History (${scans.length} latest)</b>\n👤 <b>User:</b> ${safeUser}\n`;

  const footer =
    lang === 'km'
      ? `\n💡 ប្រើ <code>/report</code> ដើម្បីមើលរបាយការណ៍សរុបប្រចាំខែ។`
      : `\n💡 Use <code>/report</code> to view your monthly summary report.`;

  return truncateTelegramHtml(`${header}\n${entries.join('\n\n')}${footer}`);
}

export function formatSettingsTelegramHtml(
  user: StoredBotUser,
  apiServices: ApiServiceTelemetry[],
  lang: Language
): string {
  const safeUser = escapeTelegramHtml(user.username);
  const langLabel = user.language === 'km' ? '🇰🇭 ភាសាខ្មែរ (Khmer)' : '🇬🇧 English';

  const serviceLines = apiServices.map((svc) => {
    const badge =
      svc.status === 'Available'
        ? lang === 'km'
          ? '🟢 អាចប្រើបាន'
          : '🟢 Available'
        : svc.status === 'Unavailable'
          ? lang === 'km'
            ? '⚠️ មិនអាចប្រើបាន'
            : '⚠️ Unavailable'
          : svc.status === 'Error'
            ? lang === 'km'
              ? '❌ កំហុស'
              : '❌ Error'
            : '⏳ Checking';
    return `• ${escapeTelegramHtml(svc.name)}: <b>${badge}</b>`;
  });

  if (lang === 'km') {
    return truncateTelegramHtml(
      [
        `⚙️ <b>ការកំណត់គណនី និងប្រព័ន្ធ</b>`,
        '',
        `👤 <b>ឈ្មោះអ្នកប្រើ:</b> ${safeUser}`,
        `🆔 <b>Chat ID:</b> <code>${user.chatId}</code>`,
        `🌐 <b>ភាសាបច្ចុប្បន្ន:</b> ${langLabel}`,
        '',
        `🛡️ <b>ស្ថានភាពប្រភពសន្តិសុខ (API):</b>`,
        ...serviceLines,
        '',
        `💡 ចុចប៊ូតុងខាងក្រោមដើម្បីប្តូរភាសា ឬមើលរបាយការណ៍ប្រចាំខែ។`,
      ].join('\n')
    );
  }

  return truncateTelegramHtml(
    [
      `⚙️ <b>Account & System Settings</b>`,
      '',
      `👤 <b>User:</b> ${safeUser}`,
      `🆔 <b>Chat ID:</b> <code>${user.chatId}</code>`,
      `🌐 <b>Current Language:</b> ${langLabel}`,
      '',
      `🛡️ <b>Security API Availability:</b>`,
      ...serviceLines,
      '',
      `💡 Use the buttons below to switch language or open your monthly report.`,
    ].join('\n')
  );
}

export function formatLanguagePromptTelegramHtml(lang: Language): string {
  return lang === 'km'
    ? `🌐 <b>ការកំណត់ភាសា (Language Settings)</b>\n\nសូមជ្រើសរើសភាសាដែលអ្នកចង់ប្រើសម្រាប់របាយការណ៍ និងការជូនដំណឹង៖`
    : `🌐 <b>Language Settings</b>\n\nChoose your preferred language for scan reports and security alerts:`;
}

export function formatTipsTelegramHtml(lang: Language): string {
  const tips = TRANSLATIONS[lang].securityTips;
  const title =
    lang === 'km'
      ? `🛡️ <b>គន្លឹះសុវត្ថិភាពឌីជីថលសំខាន់ៗ</b>`
      : `🛡️ <b>Essential Digital Security Tips</b>`;
  const body = tips
    .map(
      (tip, idx) =>
        `<b>${idx + 1}. ${escapeTelegramHtml(tip.title)}</b>\n• ${escapeTelegramHtml(tip.summary)}\n🛠️ <i>${escapeTelegramHtml(tip.action)}</i>`
    )
    .join('\n\n');
  return truncateTelegramHtml(`${title}\n\n${body}`);
}

export function formatAboutTelegramHtml(lang: Language): string {
  const sections = TRANSLATIONS[lang].aboutSections;
  const title =
    lang === 'km'
      ? `ℹ️ <b>អំពី Komnot · Ching Jang Detection</b>`
      : `ℹ️ <b>About Komnot · Ching Jang Detection</b>`;
  const body = sections
    .map((s) => `🛡️ <b>${escapeTelegramHtml(s.title)}</b>\n${escapeTelegramHtml(s.body)}`)
    .join('\n\n');
  return truncateTelegramHtml(`${title}\n\n${body}`);
}

export function formatErrorTelegramHtml(
  lang: Language,
  rawError: string,
  options?: { isApiUnavailable?: boolean }
): string {
  const safeErr = escapeTelegramHtml(rawError || 'Unexpected error');
  if (lang === 'km') {
    if (options?.isApiUnavailable) {
      return truncateTelegramHtml(
        [
          `⚠️ <b>សេវាកម្ម API មិនអាចប្រើបានបណ្តោះអាសន្ន</b>`,
          '',
          `🔍 <b>មូលហេតុ:</b> ${safeErr}`,
          '',
          `🛠️ <b>អ្វីដែលត្រូវធ្វើបន្ទាប់:</b>`,
          `• សូមព្យាយាមម្តងទៀតក្នុងពេលបន្តិច ឬប្រើមុខងារស្កេនផ្សេងទៀត។`,
          `• កុំទាន់បើកឯកសារ ឬលីងដែលមិនទាន់បានផ្ទៀងផ្ទាត់។`,
        ].join('\n')
      );
    }
    return truncateTelegramHtml(
      [
        `❌ <b>មិនអាចបញ្ចប់ការស្កេនបានទេ</b>`,
        '',
        `⚠️ <b>មូលហេតុ:</b> ${safeErr}`,
        '',
        `🛠️ <b>អ្វីដែលត្រូវធ្វើបន្ទាប់:</b>`,
        `• សូមពិនិត្យតំណភ្ជាប់ ឬទម្រង់ឯកសារ (PDF, DOCX, DOC, TXT, JPG, PNG ≤ 10 MB)។`,
        `• សូមសាកល្បងផ្ញើម្តងទៀត ឬប្រើ <code>/help</code> សម្រាប់ការណែនាំ។`,
      ].join('\n')
    );
  }

  if (options?.isApiUnavailable) {
    return truncateTelegramHtml(
      [
        `⚠️ <b>External API Temporarily Unavailable</b>`,
        '',
        `🔍 <b>Details:</b> ${safeErr}`,
        '',
        `🛠️ <b>Next Steps:</b>`,
        `• Please retry shortly or avoid opening unverified targets until checked.`,
      ].join('\n')
    );
  }

  return truncateTelegramHtml(
    [
      `❌ <b>Scan Could Not Complete</b>`,
      '',
      `⚠️ <b>Reason:</b> ${safeErr}`,
      '',
      `🛠️ <b>Next Steps:</b>`,
      `• Verify the URL format or supported file type (PDF, DOCX, DOC, TXT, JPG, PNG ≤ 10 MB).`,
      `• Try sending again or use <code>/help</code> for instructions.`,
    ].join('\n')
  );
}
