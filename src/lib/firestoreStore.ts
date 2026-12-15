import {
  collection,
  deleteDoc,
  doc,
  getDoc,
  getDocs,
  limit,
  query,
  serverTimestamp,
  setDoc,
  Timestamp,
  updateDoc,
  where,
} from 'firebase/firestore';
import type { User } from 'firebase/auth';
import { db, handleFirestoreError, OperationType } from './firebase';
import type {
  Language,
  ScanReport,
  StoredScanRecord,
  SystemLogRecord,
  UserProfileRecord,
} from '../shared/types';

export const ADMIN_EMAIL = 'lyychhengtaing@gmail.com';
const SAFE_ID_RE = /^[a-zA-Z0-9_-]{1,128}$/;

function assertSafeDocId(id: string, label: string): string {
  if (!id || !SAFE_ID_RE.test(id)) {
    throw new Error(`Invalid ${label} identifier.`);
  }
  return id;
}

function toMillis(val: unknown): number {
  if (val instanceof Timestamp) return val.toMillis();
  if (typeof val === 'number') return val;
  return Date.now();
}

export async function upsertUserProfile(
  user: User,
  preferredLanguage: Language,
  options?: { updateLanguage?: boolean }
): Promise<UserProfileRecord> {
  const uid = assertSafeDocId(user.uid, 'user UID');
  const path = `users/${uid}`;
  try {
    const ref = doc(db, 'users', uid);
    const snap = await getDoc(ref);
    if (!snap.exists()) {
      const payload = {
        uid,
        username: (user.displayName || user.email || 'User').slice(0, 120),
        email: (user.email || 'unknown@example.com').slice(0, 254),
        preferredLanguage,
        accountStatus: 'active' as const,
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      };
      await setDoc(ref, payload);
      return {
        uid,
        username: payload.username,
        email: payload.email,
        preferredLanguage,
        accountStatus: 'active',
        createdAtMs: Date.now(),
      };
    }

    const existing = snap.data();
    const effectiveStatus = existing.accountStatus === 'suspended' ? 'suspended' : 'active';
    const nextLang: Language = options?.updateLanguage
      ? preferredLanguage
      : existing.preferredLanguage === 'km'
        ? 'km'
        : 'en';

    if (effectiveStatus === 'active') {
      await updateDoc(ref, {
        username: (user.displayName || user.email || 'User').slice(0, 120),
        preferredLanguage: nextLang,
        updatedAt: serverTimestamp(),
      });
    }

    return {
      uid,
      username: String(existing.username || user.displayName || 'User'),
      email: String(existing.email || user.email || ''),
      preferredLanguage: nextLang,
      accountStatus: effectiveStatus,
      telegramUserId: existing.telegramUserId ? String(existing.telegramUserId) : undefined,
      createdAtMs: toMillis(existing.createdAt),
    };
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, path);
  }
}

export async function saveScanToFirestore(
  uid: string,
  report: ScanReport,
  language: Language
): Promise<void> {
  const safeUid = assertSafeDocId(uid, 'user UID');
  const safeScanId = assertSafeDocId(report.scanId, 'scan ID');
  const scanPath = `scans/${safeScanId}`;
  try {
    const evidenceSummary = report.evidence
      .slice(0, 20)
      .map((e) => (language === 'km' ? e.descriptionKm : e.descriptionEn).slice(0, 490));
    const threatSources = report.threatIntel
      .slice(0, 10)
      .map((t) => `${t.source}: ${t.verdict}`.slice(0, 190));

    await setDoc(doc(db, 'scans', safeScanId), {
      scanId: safeScanId,
      ownerUid: safeUid,
      scanType: report.scanType,
      targetSummary: report.target.slice(0, 512),
      riskScore: Math.max(0, Math.min(100, Math.round(report.riskScore))),
      riskLevel: report.riskLevel,
      detectionStatus: report.detectionStatus,
      language,
      evidenceSummary,
      threatSources,
      scoreExplanation: (language === 'km'
        ? report.scoreExplanationKm
        : report.scoreExplanationEn
      ).slice(0, 2000),
      recommendation: (language === 'km'
        ? report.recommendationKm
        : report.recommendationEn
      ).slice(0, 2000),
      limitations: (language === 'km'
        ? report.limitationsKm
        : report.limitationsEn
      ).slice(0, 2000),
      documentDeleted: Boolean(report.documentDeleted),
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    });

    // Save threat intelligence entries cleanly matching ThreatIntelRecord schema
    for (const ti of report.threatIntel.slice(0, 4)) {
      const threatId = `${safeScanId}_${ti.source}`.replace(/[^a-zA-Z0-9_\-]/g, '_');
      await setDoc(doc(db, 'threatIntel', threatId), {
        threatId,
        verifiedByUid: safeUid,
        targetKey: report.target.slice(0, 512),
        targetType: 'url',
        source: ti.source,
        verdict: ti.verdict,
        details: ti.details.slice(0, 1000),
        createdAt: serverTimestamp(),
      });
    }

    // Append audit log
    const logId = `LOG_${safeScanId}`;
    await setDoc(doc(db, 'systemLogs', logId), {
      logId,
      ownerUid: safeUid,
      eventType: report.riskScore >= 61 ? 'security_block' : 'scan',
      severity: report.riskScore >= 61 ? 'warning' : 'info',
      message: `Scan ${safeScanId} (${report.scanType}) completed with score ${report.riskScore}/100 [${report.detectionStatus}].`.slice(
        0,
        1000
      ),
      createdAt: serverTimestamp(),
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, scanPath);
  }
}

export async function fetchUserScans(uid: string): Promise<StoredScanRecord[]> {
  const safeUid = assertSafeDocId(uid, 'user UID');
  const path = 'scans';
  try {
    const q = query(
      collection(db, path),
      where('ownerUid', '==', safeUid),
      limit(50)
    );
    const snap = await getDocs(q);
    return snap.docs
      .map((d) => {
        const data = d.data();
        return {
          scanId: String(data.scanId),
          ownerUid: String(data.ownerUid),
          scanType: data.scanType,
          targetSummary: String(data.targetSummary),
          riskScore: Number(data.riskScore ?? 0),
          riskLevel: data.riskLevel,
          detectionStatus: data.detectionStatus,
          language: data.language === 'km' ? 'km' : 'en',
          evidenceSummary: Array.isArray(data.evidenceSummary) ? data.evidenceSummary : [],
          threatSources: Array.isArray(data.threatSources) ? data.threatSources : [],
          scoreExplanation: data.scoreExplanation ? String(data.scoreExplanation) : undefined,
          recommendation: String(data.recommendation ?? ''),
          limitations: data.limitations ? String(data.limitations) : undefined,
          documentDeleted: Boolean(data.documentDeleted),
          createdAtMs: toMillis(data.createdAt),
        } as StoredScanRecord;
      })
      .sort((a, b) => b.createdAtMs - a.createdAtMs);
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, path);
  }
}

export async function deleteUserScan(scanId: string): Promise<void> {
  const safeScanId = assertSafeDocId(scanId, 'scan ID');
  const path = `scans/${safeScanId}`;
  try {
    await deleteDoc(doc(db, 'scans', safeScanId));
  } catch (error) {
    handleFirestoreError(error, OperationType.DELETE, path);
  }
}

export async function markScanDocumentDeleted(scanId: string): Promise<void> {
  const safeScanId = assertSafeDocId(scanId, 'scan ID');
  const path = `scans/${safeScanId}`;
  try {
    await updateDoc(doc(db, 'scans', safeScanId), {
      documentDeleted: true,
      updatedAt: serverTimestamp(),
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.UPDATE, path);
  }
}

export async function fetchAdminSnapshot(): Promise<{
  users: UserProfileRecord[];
  scans: StoredScanRecord[];
  logs: SystemLogRecord[];
}> {
  try {
    const [usersSnap, scansSnap, logsSnap] = await Promise.all([
      getDocs(query(collection(db, 'users'), limit(100))),
      getDocs(query(collection(db, 'scans'), limit(100))),
      getDocs(query(collection(db, 'systemLogs'), limit(100))),
    ]);

    const users: UserProfileRecord[] = usersSnap.docs.map((d) => {
      const data = d.data();
      return {
        uid: String(data.uid),
        username: String(data.username),
        email: String(data.email),
        preferredLanguage: data.preferredLanguage === 'km' ? 'km' : 'en',
        accountStatus: data.accountStatus === 'suspended' ? 'suspended' : 'active',
        telegramUserId: data.telegramUserId ? String(data.telegramUserId) : undefined,
        createdAtMs: toMillis(data.createdAt),
      };
    });

    const scans: StoredScanRecord[] = scansSnap.docs
      .map((d) => {
        const data = d.data();
        return {
          scanId: String(data.scanId),
          ownerUid: String(data.ownerUid),
          scanType: data.scanType,
          targetSummary: String(data.targetSummary),
          riskScore: Number(data.riskScore ?? 0),
          riskLevel: data.riskLevel,
          detectionStatus: data.detectionStatus,
          language: data.language === 'km' ? 'km' : 'en',
          evidenceSummary: Array.isArray(data.evidenceSummary) ? data.evidenceSummary : [],
          threatSources: Array.isArray(data.threatSources) ? data.threatSources : [],
          scoreExplanation: data.scoreExplanation ? String(data.scoreExplanation) : undefined,
          recommendation: String(data.recommendation ?? ''),
          limitations: data.limitations ? String(data.limitations) : undefined,
          documentDeleted: Boolean(data.documentDeleted),
          createdAtMs: toMillis(data.createdAt),
        } as StoredScanRecord;
      })
      .sort((a, b) => b.createdAtMs - a.createdAtMs);

    const logs: SystemLogRecord[] = logsSnap.docs
      .map((d) => {
        const data = d.data();
        return {
          logId: String(data.logId),
          ownerUid: String(data.ownerUid),
          eventType: data.eventType,
          severity: data.severity,
          message: String(data.message),
          createdAtMs: toMillis(data.createdAt),
        } as SystemLogRecord;
      })
      .sort((a, b) => b.createdAtMs - a.createdAtMs);

    return { users, scans, logs };
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, 'admin_snapshot');
  }
}

export async function toggleUserStatusByAdmin(
  targetUid: string,
  nextStatus: 'active' | 'suspended'
): Promise<void> {
  const safeUid = assertSafeDocId(targetUid, 'target UID');
  const path = `users/${safeUid}`;
  try {
    await updateDoc(doc(db, 'users', safeUid), {
      accountStatus: nextStatus,
      updatedAt: serverTimestamp(),
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.UPDATE, path);
  }
}
