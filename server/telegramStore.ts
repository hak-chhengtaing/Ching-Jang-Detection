import fs from 'node:fs';
import path from 'node:path';
import type { DetectionStatus, Language, RiskLevel, ScanReport, ScanType } from '../src/shared/types';

export interface StoredBotUser {
  chatId: number;
  username: string;
  language: Language;
  createdAtMs: number;
  updatedAtMs: number;
}

export interface StoredBotScan {
  scanId: string;
  chatId: number;
  username: string;
  scanType: ScanType;
  target: string;
  riskScore: number;
  riskLevel: RiskLevel;
  detectionStatus: DetectionStatus;
  createdAtMs: number;
}

export interface MonthlyReportStats {
  monthLabelEn: string;
  monthLabelKm: string;
  totalScans: number;
  filesCount: number;
  urlsCount: number;
  messagesCount: number;
  totalThreats: number;
  dangerousCount: number;
  suspiciousCount: number;
  safeCount: number;
  inconclusiveCount: number;
  highestScore: number;
  warnedCount: number;
}

interface PersistedBotDatabase {
  users: Record<string, StoredBotUser>;
  scans: StoredBotScan[];
}

const DEFAULT_DB_PATH = path.resolve(process.cwd(), '.data', 'telegram_bot_db.json');

const KHMER_MONTHS = [
  'មករា',
  'កុម្ភៈ',
  'មីនា',
  'មេសា',
  'ឧសភា',
  'មិថុនា',
  'កក្កដា',
  'សីហា',
  'កញ្ញា',
  'តុលា',
  'វិច្ឆិកា',
  'ធ្នូ',
];

const ENGLISH_MONTHS = [
  'January',
  'February',
  'March',
  'April',
  'May',
  'June',
  'July',
  'August',
  'September',
  'October',
  'November',
  'December',
];

export class TelegramBotDatabase {
  private readonly dbPath: string;
  private data: PersistedBotDatabase;

  constructor(dbPath = process.env.TELEGRAM_DB_PATH?.trim() || DEFAULT_DB_PATH) {
    this.dbPath = dbPath;
    this.data = this.loadFromDisk();
  }

  private loadFromDisk(): PersistedBotDatabase {
    try {
      if (fs.existsSync(this.dbPath)) {
        const raw = fs.readFileSync(this.dbPath, 'utf8');
        const parsed = JSON.parse(raw) as Partial<PersistedBotDatabase>;
        return {
          users: parsed.users && typeof parsed.users === 'object' ? parsed.users : {},
          scans: Array.isArray(parsed.scans) ? parsed.scans : [],
        };
      }
    } catch (err) {
      console.error('Failed loading Telegram bot database, starting clean:', err);
    }
    return { users: {}, scans: [] };
  }

  private persistToDisk() {
    try {
      const dir = path.dirname(this.dbPath);
      if (!fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true });
      }
      const tmpPath = `${this.dbPath}.tmp`;
      fs.writeFileSync(tmpPath, JSON.stringify(this.data, null, 2), 'utf8');
      fs.renameSync(tmpPath, this.dbPath);
    } catch (err) {
      console.error('Failed persisting Telegram bot database:', err);
    }
  }

  getOrUpsertUser(chatId: number, username?: string): StoredBotUser {
    const key = String(chatId);
    const now = Date.now();
    const existing = this.data.users[key];
    if (existing) {
      if (username && username.trim() && existing.username !== username.trim()) {
        existing.username = username.trim().slice(0, 120);
        existing.updatedAtMs = now;
        this.persistToDisk();
      }
      return existing;
    }

    const created: StoredBotUser = {
      chatId,
      username: username?.trim().slice(0, 120) || `User_${chatId}`,
      language: 'km',
      createdAtMs: now,
      updatedAtMs: now,
    };
    this.data.users[key] = created;
    this.persistToDisk();
    return created;
  }

  setUserLanguage(chatId: number, language: Language, username?: string): StoredBotUser {
    const user = this.getOrUpsertUser(chatId, username);
    user.language = language;
    user.updatedAtMs = Date.now();
    this.persistToDisk();
    return user;
  }

  recordScan(chatId: number, username: string, report: ScanReport): StoredBotScan {
    this.getOrUpsertUser(chatId, username);
    const createdAtMs = new Date(report.scannedAt).getTime() || Date.now();
    const record: StoredBotScan = {
      scanId: report.scanId,
      chatId,
      username: username.trim().slice(0, 120) || `User_${chatId}`,
      scanType: report.scanType,
      target: (report.fileInfo?.originalFilename || report.target).slice(0, 512),
      riskScore: report.riskScore,
      riskLevel: report.riskLevel,
      detectionStatus: report.detectionStatus,
      createdAtMs,
    };
    this.data.scans = [record, ...this.data.scans.filter((s) => s.scanId !== record.scanId)].slice(
      0,
      5000
    );
    this.persistToDisk();
    return record;
  }

  getUserHistory(chatId: number, limitCount = 10): StoredBotScan[] {
    return this.data.scans
      .filter((s) => s.chatId === chatId)
      .sort((a, b) => b.createdAtMs - a.createdAtMs)
      .slice(0, limitCount);
  }

  getMonthlyReportStats(chatId: number, referenceDate = new Date()): MonthlyReportStats {
    const year = referenceDate.getFullYear();
    const month = referenceDate.getMonth();
    const startMs = new Date(year, month, 1, 0, 0, 0, 0).getTime();
    const endMs = new Date(year, month + 1, 1, 0, 0, 0, 0).getTime();

    const monthlyScans = this.data.scans.filter(
      (s) => s.chatId === chatId && s.createdAtMs >= startMs && s.createdAtMs < endMs
    );

    let filesCount = 0;
    let urlsCount = 0;
    let messagesCount = 0;
    let dangerousCount = 0;
    let suspiciousCount = 0;
    let safeCount = 0;
    let inconclusiveCount = 0;
    let highestScore = 0;

    for (const s of monthlyScans) {
      if (s.scanType === 'document' || s.scanType === 'image' || s.scanType === 'qr') {
        filesCount += 1;
      } else if (s.scanType === 'url') {
        urlsCount += 1;
      } else if (s.scanType === 'message') {
        messagesCount += 1;
      }

      if (s.riskScore > highestScore) {
        highestScore = s.riskScore;
      }

      if (s.detectionStatus === 'CONFIRMED_MALICIOUS' || s.riskScore >= 61) {
        dangerousCount += 1;
      } else if (s.detectionStatus === 'SUSPICIOUS' || s.riskScore >= 21) {
        suspiciousCount += 1;
      } else if (s.detectionStatus === 'INCONCLUSIVE' || s.detectionStatus === 'UNKNOWN') {
        inconclusiveCount += 1;
      } else {
        safeCount += 1;
      }
    }

    const totalThreats = dangerousCount + suspiciousCount;

    return {
      monthLabelEn: `${ENGLISH_MONTHS[month]} ${year}`,
      monthLabelKm: `${KHMER_MONTHS[month]} ${year}`,
      totalScans: monthlyScans.length,
      filesCount,
      urlsCount,
      messagesCount,
      totalThreats,
      dangerousCount,
      suspiciousCount,
      safeCount,
      inconclusiveCount,
      highestScore,
      warnedCount: totalThreats,
    };
  }
}

export const telegramDb = new TelegramBotDatabase();
