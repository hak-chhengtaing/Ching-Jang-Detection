import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { Language } from '../src/shared/types';

export interface AuthAccountRecord {
  uid: string;
  email: string;
  displayName: string;
  photoUrl?: string;
  emailVerified: boolean;
  provider: 'google' | 'firebase';
  googleSub?: string;
  preferredLanguage: Language;
  accountStatus: 'active' | 'suspended';
  createdAtMs: number;
  updatedAtMs: number;
  lastLoginAtMs: number;
}

interface PersistedAuthDb {
  usersByUid: Record<string, AuthAccountRecord>;
  uidByEmail: Record<string, string>;
}

const DEFAULT_AUTH_DB_PATH = path.resolve(process.cwd(), '.data', 'auth_users_db.json');

// Process-scoped ephemeral fallback signing secret if SESSION_SECRET env var is not configured
const EPHEMERAL_SESSION_SECRET = crypto.randomBytes(32);

function getSessionSigningSecret(): Buffer {
  const configured = process.env.SESSION_SECRET?.trim();
  if (configured && configured.length >= 16) {
    return crypto.createHash('sha256').update(configured).digest();
  }
  return EPHEMERAL_SESSION_SECRET;
}

export interface SessionCookiePayload {
  uid: string;
  email: string;
  emailVerified: boolean;
  isAdmin: boolean;
  name?: string;
  picture?: string;
  provider: 'google' | 'firebase';
  iat: number;
  exp: number;
}

const SESSION_TTL_SEC = 60 * 60 * 24 * 7; // 7 days

export function createSignedSessionToken(
  user: Omit<SessionCookiePayload, 'iat' | 'exp'>,
  ttlSeconds = SESSION_TTL_SEC
): string {
  const nowSec = Math.floor(Date.now() / 1000);
  const payload: SessionCookiePayload = {
    ...user,
    iat: nowSec,
    exp: nowSec + ttlSeconds,
  };
  const payloadB64 = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto
    .createHmac('sha256', getSessionSigningSecret())
    .update(payloadB64)
    .digest('base64url');
  return `${payloadB64}.${sig}`;
}

export function verifySignedSessionToken(token: string): SessionCookiePayload {
  const parts = token.split('.');
  if (parts.length !== 2) {
    throw new Error('Malformed session cookie.');
  }
  const [payloadB64, sigB64] = parts;
  const expectedSig = crypto
    .createHmac('sha256', getSessionSigningSecret())
    .update(payloadB64)
    .digest();
  const actualSig = Buffer.from(sigB64, 'base64url');
  if (
    expectedSig.length !== actualSig.length ||
    !crypto.timingSafeEqual(expectedSig, actualSig)
  ) {
    throw new Error('Invalid session signature.');
  }

  let payload: SessionCookiePayload;
  try {
    payload = JSON.parse(
      Buffer.from(payloadB64, 'base64url').toString('utf8')
    ) as SessionCookiePayload;
  } catch {
    throw new Error('Corrupted session payload.');
  }

  const nowSec = Math.floor(Date.now() / 1000);
  if (!payload.uid || !payload.email || typeof payload.exp !== 'number') {
    throw new Error('Incomplete session payload.');
  }
  if (payload.exp <= nowSec) {
    throw new Error('Session cookie has expired. Please sign in again.');
  }
  return payload;
}

export class AuthAccountStore {
  private readonly dbPath: string;
  private data: PersistedAuthDb;

  constructor(dbPath = process.env.AUTH_DB_PATH?.trim() || DEFAULT_AUTH_DB_PATH) {
    this.dbPath = dbPath;
    this.data = this.loadFromDisk();
  }

  private loadFromDisk(): PersistedAuthDb {
    try {
      if (fs.existsSync(this.dbPath)) {
        const raw = fs.readFileSync(this.dbPath, 'utf8');
        const parsed = JSON.parse(raw) as Partial<PersistedAuthDb>;
        return {
          usersByUid:
            parsed.usersByUid && typeof parsed.usersByUid === 'object' ? parsed.usersByUid : {},
          uidByEmail:
            parsed.uidByEmail && typeof parsed.uidByEmail === 'object' ? parsed.uidByEmail : {},
        };
      }
    } catch (err) {
      console.error('Failed loading auth account store, starting clean:', err);
    }
    return { usersByUid: {}, uidByEmail: {} };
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
      console.error('Failed persisting auth account store:', err);
    }
  }

  /**
   * Automatically creates an account on first verified Google/Firebase login
   * and links subsequent logins for the same verified email to prevent duplicates.
   */
  upsertVerifiedUser(input: {
    uid: string;
    email: string;
    displayName?: string;
    photoUrl?: string;
    emailVerified: boolean;
    provider: 'google' | 'firebase';
    googleSub?: string;
    preferredLanguage?: Language;
  }): { account: AuthAccountRecord; created: boolean } {
    if (!input.emailVerified) {
      throw new Error('Verified email address is required to link or create an account.');
    }
    const normalizedEmail = input.email.trim().toLowerCase();
    if (!normalizedEmail || !normalizedEmail.includes('@')) {
      throw new Error('Valid email address is required.');
    }

    const now = Date.now();
    const existingUidByEmail = this.data.uidByEmail[normalizedEmail];
    const resolvedUid = existingUidByEmail || input.uid;
    const existing = this.data.usersByUid[resolvedUid];

    if (existing) {
      existing.displayName = (input.displayName?.trim() || existing.displayName).slice(0, 120);
      if (input.photoUrl?.trim()) {
        existing.photoUrl = input.photoUrl.trim().slice(0, 512);
      }
      if (input.googleSub && !existing.googleSub) {
        existing.googleSub = input.googleSub;
      }
      existing.emailVerified = true;
      existing.lastLoginAtMs = now;
      existing.updatedAtMs = now;
      this.data.uidByEmail[normalizedEmail] = existing.uid;
      this.persistToDisk();
      return { account: { ...existing }, created: false };
    }

    const created: AuthAccountRecord = {
      uid: resolvedUid,
      email: normalizedEmail,
      displayName: (input.displayName?.trim() || normalizedEmail.split('@')[0] || 'User').slice(
        0,
        120
      ),
      ...(input.photoUrl?.trim() ? { photoUrl: input.photoUrl.trim().slice(0, 512) } : {}),
      emailVerified: true,
      provider: input.provider,
      ...(input.googleSub ? { googleSub: input.googleSub } : {}),
      preferredLanguage: input.preferredLanguage === 'en' ? 'en' : 'km',
      accountStatus: 'active',
      createdAtMs: now,
      updatedAtMs: now,
      lastLoginAtMs: now,
    };

    this.data.usersByUid[resolvedUid] = created;
    this.data.uidByEmail[normalizedEmail] = resolvedUid;
    this.persistToDisk();
    return { account: { ...created }, created: true };
  }

  getByUid(uid: string): AuthAccountRecord | null {
    const rec = this.data.usersByUid[uid];
    return rec ? { ...rec } : null;
  }

  getByEmail(email: string): AuthAccountRecord | null {
    const uid = this.data.uidByEmail[email.trim().toLowerCase()];
    return uid ? this.getByUid(uid) : null;
  }

  updateLanguage(uid: string, language: Language): AuthAccountRecord | null {
    const rec = this.data.usersByUid[uid];
    if (!rec) return null;
    rec.preferredLanguage = language === 'en' ? 'en' : 'km';
    rec.updatedAtMs = Date.now();
    this.persistToDisk();
    return { ...rec };
  }

  countAccounts(): number {
    return Object.keys(this.data.usersByUid).length;
  }
}

export const authAccountStore = new AuthAccountStore();
