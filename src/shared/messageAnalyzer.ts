import type { EvidenceItem } from './types';
import { extractUrlsFromText } from './urlAnalyzer';

export interface MessageHeuristicOutput {
  evidence: EvidenceItem[];
  extractedUrls: string[];
  matchedPhrases: string[];
}

const RULE_PATTERNS: Array<{
  id: string;
  weight: number;
  severity: 'high' | 'medium' | 'low';
  regex: RegExp;
  descEn: string;
  descKm: string;
}> = [
  {
    id: 'msg_otp_password_request',
    weight: 30,
    severity: 'high',
    regex: /\b(otp|one[- ]time[- ]pass(word|code)|pin\s*code|cvv|seed\s*phrase|recovery\s*phrase|2fa\s*code)\b|លេខកូដ\s*otp|ពាក្យសម្ងាត់|លេខសម្ងាត់/i,
    descEn: 'Requests sensitive authentication secrets (OTP, PIN, password, or wallet recovery phrase).',
    descKm: 'ស្នើសុំព័ត៌មានសម្ងាត់សំខាន់ៗ (លេខកូដ OTP, PIN, ពាក្យសម្ងាត់ ឬឃ្លាសម្ងាត់កាបូបលុយ)។',
  },
  {
    id: 'msg_urgency_suspension',
    weight: 18,
    severity: 'medium',
    regex: /\b(urgent|immediately|account\s+(suspended|locked|frozen|compromised)|within\s+24\s+hours|act\s+now|verify\s+now)\b|បន្ទាន់|ត្រូវបានផ្អាក|ត្រូវបានបិទ|ផ្ទៀងផ្ទាត់ភ្លាម/i,
    descEn: 'Uses artificial urgency or account-suspension threats to pressure quick action.',
    descKm: 'ប្រើសម្ពាធភាពបន្ទាន់ ឬការគំរាមផ្អាកគណនី ដើម្បីបង្ខំឱ្យធ្វើសកម្មភាពភ្លាមៗ។',
  },
  {
    id: 'msg_fake_prize_giveaway',
    weight: 22,
    severity: 'medium',
    regex: /\b(congratulations|you\s+(won|have\s+won)|claim\s+your\s+(prize|reward|bonus)|lottery|airdrop\s+winner)\b|ឈ្នះរង្វាន់|អបអរសាទរ.*រង្វាន់|ទទួលរង្វាន់/i,
    descEn: 'Promises unsolicited prizes, lottery winnings, or giveaways requiring a claim step.',
    descKm: 'សន្យាផ្តល់រង្វាន់ ឆ្នោត ឬអំណោយដោយមិនបានរំពឹងទុក ដែលតម្រូវឱ្យចុចទាមទារ។',
  },
  {
    id: 'msg_investment_scam',
    weight: 24,
    severity: 'high',
    regex: /\b(guaranteed\s+(profit|return)|double\s+your\s+money|risk[- ]free\s+investment|daily\s+profit\s+\d+%|vip\s+trading\s+signal)\b|វិនិយោគ.*ចំណេញ|ចំណេញប្រចាំថ្ងៃ|ប្រាក់ចំណេញធានា/i,
    descEn: 'Promotes guaranteed high-return or risk-free investment schemes.',
    descKm: 'ផ្សព្វផ្សាយគម្រោងវិនិយោគដែលធានាប្រាក់ចំណេញខ្ពស់ ឬគ្មានហានិភ័យ។',
  },
  {
    id: 'msg_fake_job_task',
    weight: 20,
    severity: 'medium',
    regex: /\b(earn\s+\$?\d+\s*(per|\/)\s*(day|hour)|part[- ]time\s+online\s+job|like\s+videos?\s+and\s+earn|deposit\s+to\s+unlock\s+task)\b|ការងារអនឡាញ|ចុចឡាយ.*រកលុយ|បង់ប្រាក់កក់.*ការងារ/i,
    descEn: 'Shows hallmarks of task-based online job scams (high daily pay for simple clicks or upfront deposit).',
    descKm: 'មានសញ្ញានៃការបោកប្រាស់ការងារអនឡាញ (ប្រាក់ខែខ្ពស់សម្រាប់ការងារងាយៗ ឬតម្រូវឱ្យបង់ប្រាក់កក់)។',
  },
  {
    id: 'msg_bank_gov_impersonation',
    weight: 20,
    severity: 'medium',
    regex: /\b(aba\s*bank|acleda|wing\s*bank|national\s+bank|tax\s+department|customs\s+fee|police\s+warrant)\b.*(verify|transfer|fee|pay|click|update)|ធនាគារ\s*(aba|អេស៊ីលីដា|វីង)|អគ្គនាយកដ្ឋានពន្ធដារ/i,
    descEn: 'References a financial institution or government body paired with a payment or verification demand.',
    descKm: 'យោងទៅលើស្ថាប័នហិរញ្ញវត្ថុ ឬរដ្ឋាភិបាល រួមជាមួយសំណើឱ្យផ្ទេរប្រាក់ ឬផ្ទៀងផ្ទាត់។',
  },
  {
    id: 'msg_upfront_transfer',
    weight: 22,
    severity: 'high',
    regex: /\b(processing\s+fee|unlock\s+fee|tax\s+fee\s+before\s+withdrawal|send\s+usdt|wire\s+transfer\s+to\s+release)\b|ថ្លៃសេវា.*មុនដកប្រាក់|ផ្ទេរប្រាក់មុន/i,
    descEn: 'Requests an advance transfer, processing fee, or crypto deposit to release funds.',
    descKm: 'ស្នើសុំឱ្យផ្ទេរប្រាក់ ឬបង់ថ្លៃសេវាជាមុន ដើម្បីដោះសោ ឬដកប្រាក់។',
  },
];

export function analyzeMessageHeuristics(text: string): MessageHeuristicOutput {
  const evidence: EvidenceItem[] = [];
  const matchedPhrases: string[] = [];

  for (const rule of RULE_PATTERNS) {
    const match = text.match(rule.regex);
    if (match) {
      matchedPhrases.push(match[0]);
      evidence.push({
        id: rule.id,
        category: 'content',
        severity: rule.severity,
        weight: rule.weight,
        descriptionEn: rule.descEn,
        descriptionKm: rule.descKm,
      });
    }
  }

  const extractedUrls = extractUrlsFromText(text);
  if (extractedUrls.length > 0) {
    evidence.push({
      id: 'msg_contains_urls',
      category: 'technical',
      severity: 'info',
      weight: 4,
      descriptionEn: `Contains ${extractedUrls.length} embedded URL(s) extracted for verification.`,
      descriptionKm: `មានតំណភ្ជាប់ URL ចំនួន ${extractedUrls.length} ដែលត្រូវបានស្រង់ចេញសម្រាប់ផ្ទៀងផ្ទាត់។`,
    });
  }

  return {
    evidence,
    extractedUrls,
    matchedPhrases: Array.from(new Set(matchedPhrases)),
  };
}
