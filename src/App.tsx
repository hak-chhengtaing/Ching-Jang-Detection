import React, { useEffect, useRef, useState } from 'react';
import { onAuthStateChanged, type User } from 'firebase/auth';
import {
  AlertTriangle,
  Database,
  LogIn,
  ShieldCheck,
  User as UserIcon,
  UserPlus,
  X,
} from 'lucide-react';
import type { Language, ScanReport, StoredScanRecord, UserProfileRecord } from './shared/types';
import { TRANSLATIONS } from './shared/i18n';
import {
  auth,
  formatFirebaseAuthError,
  logOut,
  registerWithEmail,
  resendVerificationEmail,
  signInWithEmail,
  testFirestoreConnection,
  type FirestoreHealthStatus,
} from './lib/firebase';
import {
  deleteUserScan,
  fetchUserScans,
  markScanDocumentDeleted,
  saveScanToFirestore,
  upsertUserProfile,
} from './lib/firestoreStore';
import { ErrorBoundary } from './components/ErrorBoundary';
import { TelegramBotWorkspace } from './components/TelegramBotWorkspace';
import { ScanHistoryView } from './components/ScanHistoryView';
import { TipsAndAboutView } from './components/TipsAndAboutView';
import { AdminDashboardView } from './components/AdminDashboardView';
import { ApiStatusStrip } from './components/ApiStatusStrip';
import { AuthFormCard } from './components/AuthFormCard';

interface ServerSessionIdentity {
  uid: string;
  email: string;
  emailVerified: boolean;
  isAdmin?: boolean;
  name?: string;
  picture?: string;
  provider?: string;
}

type ActiveTab = 'bot' | 'history' | 'tips' | 'about' | 'admin';

const LANG_STORAGE_KEY = 'scamguard_lang';

function toStoredRecord(report: ScanReport, ownerUid: string, language: Language): StoredScanRecord {
  return {
    scanId: report.scanId,
    ownerUid,
    scanType: report.scanType,
    targetSummary: report.target,
    riskScore: report.riskScore,
    riskLevel: report.riskLevel,
    detectionStatus: report.detectionStatus,
    language,
    evidenceSummary: report.evidence.map((e) =>
      language === 'km' ? e.descriptionKm : e.descriptionEn
    ),
    threatSources: report.threatIntel.map((ti) => `${ti.source}: ${ti.verdict}`),
    scoreExplanation: language === 'km' ? report.scoreExplanationKm : report.scoreExplanationEn,
    recommendation: language === 'km' ? report.recommendationKm : report.recommendationEn,
    limitations: language === 'km' ? report.limitationsKm : report.limitationsEn,
    documentDeleted: Boolean(report.documentDeleted),
    createdAtMs: new Date(report.scannedAt).getTime() || Date.now(),
  };
}

function toFullReport(rec: StoredScanRecord): ScanReport {
  return {
    scanId: rec.scanId,
    scanType: rec.scanType,
    target: rec.targetSummary,
    detectionStatus: rec.detectionStatus,
    riskScore: rec.riskScore,
    riskLevel: rec.riskLevel,
    evidence: rec.evidenceSummary.map((desc, idx) => ({
      id: `stored_${idx}`,
      category: 'technical',
      severity: rec.riskScore >= 61 ? 'high' : rec.riskScore >= 21 ? 'medium' : 'info',
      weight: 0,
      descriptionEn: desc,
      descriptionKm: desc,
    })),
    threatIntel: rec.threatSources.map((line) => {
      const [src, verdictRaw] = line.split(':').map((s) => s.trim());
      return {
        source: (src as ScanReport['threatIntel'][number]['source']) || 'VirusTotal',
        verdict: (verdictRaw as ScanReport['threatIntel'][number]['verdict']) || 'not_checked',
        details: line,
        checkedAt: new Date(rec.createdAtMs).toISOString(),
      };
    }),
    scoreBreakdown: {
      threatIntelPoints: 0,
      technicalPoints: 0,
      contentPoints: 0,
      aiPoints: 0,
      totalBeforeCap: rec.riskScore,
    },
    scoreExplanationEn: rec.scoreExplanation || `Recorded score: ${rec.riskScore}/100.`,
    scoreExplanationKm: rec.scoreExplanation || `ពិន្ទុដែលបានកត់ត្រា៖ ${rec.riskScore}/100។`,
    recommendationEn: rec.recommendation,
    recommendationKm: rec.recommendation,
    limitationsEn: rec.limitations || 'Historical scan summary.',
    limitationsKm: rec.limitations || 'សេចក្តីសង្ខេបនៃប្រវត្តិស្កេន។',
    scannedAt: new Date(rec.createdAtMs).toISOString(),
    documentDeleted: rec.documentDeleted,
  };
}

function formatDbError(err: unknown, language: Language): string {
  const raw = err instanceof Error ? err.message : String(err);
  if (raw.includes('permission') || raw.includes('PERMISSION_DENIED')) {
    return language === 'km'
      ? 'គ្មានសិទ្ធិចូលប្រើទិន្នន័យ Firestore នេះទេ (Permission denied)។'
      : 'Firestore rejected this operation due to missing permissions.';
  }
  if (raw.includes('offline') || raw.includes('network')) {
    return language === 'km'
      ? 'មិនអាចតភ្ជាប់ទៅ Firestore បានទេ (កំពុងគ្មានអ៊ីនធឺណិត)។'
      : 'Unable to reach Cloud Firestore. Please verify network connectivity.';
  }
  return language === 'km'
    ? 'ប្រតិបត្តិការទិន្នន័យ Firestore បានបរាជ័យ។ សូមព្យាយាមម្តងទៀត។'
    : 'Cloud Firestore sync failed. Changes may not be saved remotely.';
}

function AppShell() {
  const params = new URLSearchParams(window.location.search);
  const autoStart = params.get('autostart') === '1';
  const savedLang = localStorage.getItem(LANG_STORAGE_KEY) as Language | null;

  const [language, setLanguage] = useState<Language>(
    savedLang === 'km' || savedLang === 'en' ? savedLang : 'en'
  );
  const [showLanguageGate, setShowLanguageGate] = useState<boolean>(
    !autoStart && !savedLang
  );
  const [activeTab, setActiveTab] = useState<ActiveTab>('bot');
  const [user, setUser] = useState<User | null>(null);
  const [serverSessionUser, setServerSessionUser] = useState<ServerSessionIdentity | null>(null);
  const [userProfile, setUserProfile] = useState<UserProfileRecord | null>(null);
  const [authReady, setAuthReady] = useState(false);
  const [signingIn, setSigningIn] = useState(false);
  const [authModalMode, setAuthModalMode] = useState<'login' | 'register' | null>(null);
  const [historyLoading, setHistoryLoading] = useState(false);
  const [activeReport, setActiveReport] = useState<ScanReport | null>(null);
  const [reportCache, setReportCache] = useState<Record<string, ScanReport>>({});
  const [history, setHistory] = useState<StoredScanRecord[]>([]);
  const [authError, setAuthError] = useState<string | null>(null);
  const [verificationNotice, setVerificationNotice] = useState<string | null>(null);
  const [dbError, setDbError] = useState<string | null>(null);
  const [dbHealth, setDbHealth] = useState<FirestoreHealthStatus | null>(null);
  const [showProfilePanel, setShowProfilePanel] = useState(false);

  const languageRef = useRef<Language>(language);
  const userChangedLanguageRef = useRef<boolean>(Boolean(savedLang));
  const signingInRef = useRef<boolean>(false);

  useEffect(() => {
    languageRef.current = language;
    document.documentElement.lang = language;
  }, [language]);

  useEffect(() => {
    void testFirestoreConnection().then((health) => {
      setDbHealth(health);
    });
  }, []);

  const syncVerifiedUserSession = async (verifiedUser: User) => {
    setHistoryLoading(true);
    try {
      const idToken = await verifiedUser.getIdToken();
      const sessionRes = await fetch('/api/auth/session', {
        method: 'POST',
        credentials: 'include',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${idToken}`,
        },
        body: JSON.stringify({ preferredLanguage: languageRef.current }),
      });
      if (!sessionRes.ok) {
        setAuthError(
          languageRef.current === 'km'
            ? 'ការផ្ទៀងផ្ទាត់សម័យប្រើប្រាស់ជាមួយ Server មិនជោគជ័យ។'
            : `Backend session check returned HTTP ${sessionRes.status}.`
        );
      } else {
        const sessionData = (await sessionRes.json()) as {
          user?: ServerSessionIdentity;
        };
        if (sessionData.user) {
          setServerSessionUser(sessionData.user);
        }
      }

      const profile = await upsertUserProfile(verifiedUser, languageRef.current, {
        updateLanguage: userChangedLanguageRef.current,
      });
      setUserProfile(profile);

      if (!userChangedLanguageRef.current && profile.preferredLanguage !== languageRef.current) {
        setLanguage(profile.preferredLanguage);
        localStorage.setItem(LANG_STORAGE_KEY, profile.preferredLanguage);
      }

      const remoteScans = await fetchUserScans(verifiedUser.uid);
      setHistory(remoteScans);

      const health = await testFirestoreConnection();
      setDbHealth(health);
    } catch (err) {
      console.error('Failed syncing user profile/history:', err);
      setDbError(formatDbError(err, languageRef.current));
    } finally {
      setHistoryLoading(false);
    }
  };

  useEffect(() => {
    const unsub = onAuthStateChanged(auth, async (nextUser) => {
      setUser(nextUser);
      setDbError(null);

      if (!nextUser) {
        try {
          const cookieRes = await fetch('/api/auth/me', {
            credentials: 'include',
          });
          if (cookieRes.ok) {
            const data = (await cookieRes.json()) as {
              authenticated?: boolean;
              user?: ServerSessionIdentity;
              profile?: {
                uid: string;
                email: string;
                displayName?: string;
                preferredLanguage?: Language;
                accountStatus?: 'active' | 'suspended';
                createdAtMs: number;
                updatedAtMs: number;
              };
            };
            if (data.authenticated && data.user) {
              setServerSessionUser(data.user);
              if (data.profile) {
                setUserProfile({
                  uid: data.profile.uid,
                  email: data.profile.email,
                  username: data.profile.displayName || data.user.name || data.user.email,
                  preferredLanguage: data.profile.preferredLanguage || languageRef.current,
                  accountStatus: data.profile.accountStatus || 'active',
                  createdAtMs: data.profile.createdAtMs,
                });
              }
              setAuthReady(true);
              return;
            }
          }
        } catch {
          // Ignore transient network check when unauthenticated
        }

        setServerSessionUser(null);
        setUserProfile(null);
        setHistory([]);
        setActiveReport(null);
        setReportCache({});
        setShowProfilePanel(false);
        setVerificationNotice(null);
        setAuthReady(true);
        return;
      }

      setAuthError(null);
      setAuthModalMode(null);

      if (nextUser.emailVerified) {
        setVerificationNotice(null);
        await syncVerifiedUserSession(nextUser);
      } else {
        setHistory([]);
        setVerificationNotice(TRANSLATIONS[languageRef.current].profileLabels.verifyEmailNotice);
      }
      setAuthReady(true);
    });
    return unsub;
  }, []);

  const t = TRANSLATIONS[language];
  const isSuspended = userProfile?.accountStatus === 'suspended';
  const activeAuthIdentity = user
    ? {
        displayName: user.displayName || userProfile?.username || user.email || 'User',
        email: user.email || '',
        photoURL: user.photoURL || serverSessionUser?.picture || '',
      }
    : serverSessionUser
      ? {
          displayName:
            serverSessionUser.name || userProfile?.username || serverSessionUser.email || 'User',
          email: serverSessionUser.email,
          photoURL: serverSessionUser.picture || '',
        }
      : null;

  const handleLanguageChange = async (nextLang: Language) => {
    userChangedLanguageRef.current = true;
    setLanguage(nextLang);
    localStorage.setItem(LANG_STORAGE_KEY, nextLang);
    setShowLanguageGate(false);
    if (user && user.emailVerified && !isSuspended) {
      try {
        const updated = await upsertUserProfile(user, nextLang, { updateLanguage: true });
        setUserProfile(updated);
      } catch (err) {
        setDbError(formatDbError(err, nextLang));
      }
    } else if (serverSessionUser && !isSuspended) {
      try {
        await fetch('/api/user/profile', {
          method: 'PATCH',
          credentials: 'include',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ preferredLanguage: nextLang }),
        });
      } catch {
        // Ignore transient profile language sync failure
      }
    }
  };

  const handleEmailSignIn = async (email: string, password: string) => {
    if (signingInRef.current) return;
    signingInRef.current = true;
    setAuthError(null);
    setSigningIn(true);
    try {
      await signInWithEmail(email, password);
      setAuthModalMode(null);
    } catch (err) {
      setAuthError(formatFirebaseAuthError(err, language));
    } finally {
      signingInRef.current = false;
      setSigningIn(false);
    }
  };

  const handleEmailRegister = async (name: string, email: string, password: string) => {
    if (signingInRef.current) return;
    signingInRef.current = true;
    setAuthError(null);
    setSigningIn(true);
    try {
      await registerWithEmail(name, email, password);
      setAuthModalMode(null);
    } catch (err) {
      setAuthError(formatFirebaseAuthError(err, language));
    } finally {
      signingInRef.current = false;
      setSigningIn(false);
    }
  };

  const handleResendVerification = async () => {
    if (!user) return;
    setAuthError(null);
    try {
      await resendVerificationEmail(user);
      setVerificationNotice(t.profileLabels.verificationSent);
    } catch (err) {
      setAuthError(formatFirebaseAuthError(err, language));
    }
  };

  const handleRefreshVerification = async () => {
    if (!user) return;
    setAuthError(null);
    try {
      await user.reload();
      if (user.emailVerified) {
        setVerificationNotice(null);
        await syncVerifiedUserSession(user);
      } else {
        setVerificationNotice(t.profileLabels.verifyEmailNotice);
      }
    } catch (err) {
      setAuthError(formatFirebaseAuthError(err, language));
    }
  };

  const handleSignOut = async () => {
    if (signingInRef.current) return;
    signingInRef.current = true;
    setAuthError(null);
    setDbError(null);
    setVerificationNotice(null);
    try {
      await Promise.allSettled([
        logOut(),
        fetch('/api/auth/logout', { method: 'POST', credentials: 'include' }),
      ]);
      setServerSessionUser(null);
      setUserProfile(null);
      setHistory([]);
      setActiveReport(null);
      setReportCache({});
      setShowProfilePanel(false);
    } catch (err) {
      setAuthError(formatFirebaseAuthError(err, language));
    } finally {
      signingInRef.current = false;
    }
  };

  const handleScanComplete = async (report: ScanReport) => {
    setActiveReport(report);
    setReportCache((prev) => ({ ...prev, [report.scanId]: report }));
    const localRec = toStoredRecord(report, user?.uid ?? 'local_session', language);
    setHistory((prev) => [localRec, ...prev.filter((r) => r.scanId !== report.scanId)]);

    if (user && user.emailVerified) {
      if (isSuspended) {
        setDbError(
          language === 'km'
            ? 'គណនីរបស់អ្នកត្រូវបានផ្អាក ដូច្នេះមិនអាចរក្សាទុកទៅ Cloud បានទេ។'
            : 'Your account is suspended; cloud scan storage is disabled.'
        );
        return;
      }
      try {
        await saveScanToFirestore(user.uid, report, language);
      } catch (err) {
        console.error('Failed persisting scan to Firestore:', err);
        setDbError(formatDbError(err, language));
      }
    }
  };

  const handleDeleteScan = async (scanId: string) => {
    if (isSuspended) {
      setDbError(
        language === 'km'
          ? 'គណនីត្រូវបានផ្អាក មិនអាចកែប្រែទិន្នន័យ Cloud បានទេ។'
          : 'Suspended accounts cannot modify cloud records.'
      );
      return;
    }

    if (user && user.emailVerified) {
      try {
        await deleteUserScan(scanId);
      } catch (err) {
        console.error('Failed deleting scan from Firestore:', err);
        setDbError(formatDbError(err, language));
        return;
      }
    }

    setHistory((prev) => prev.filter((item) => item.scanId !== scanId));
    if (activeReport?.scanId === scanId) {
      setActiveReport(null);
    }
  };

  const handleClearAll = async () => {
    if (isSuspended) {
      setDbError(
        language === 'km'
          ? 'គណនីត្រូវបានផ្អាក មិនអាចលុបទិន្នន័យ Cloud បានទេ។'
          : 'Suspended accounts cannot clear cloud scan records.'
      );
      return;
    }

    const ids = history.map((h) => h.scanId);
    if (user && user.emailVerified) {
      const results = await Promise.allSettled(ids.map((id) => deleteUserScan(id)));
      const failedIds = new Set<string>();
      results.forEach((res, idx) => {
        if (res.status === 'rejected') {
          failedIds.add(ids[idx]);
        }
      });
      if (failedIds.size > 0) {
        setDbError(
          language === 'km'
            ? 'កំណត់ត្រាមួយចំនួនមិនអាចលុបចេញពី Firestore បានទេ។'
            : `Failed deleting ${failedIds.size} scan record(s) from Firestore.`
        );
        setHistory((prev) => prev.filter((item) => failedIds.has(item.scanId)));
        return;
      }
    }
    setHistory([]);
    setActiveReport(null);
  };

  const handleRequestDeleteDoc = async (scanId: string) => {
    if (isSuspended) return;

    if (user && user.emailVerified) {
      try {
        await markScanDocumentDeleted(scanId);
      } catch (err) {
        setDbError(formatDbError(err, language));
        return;
      }
    }

    setHistory((prev) =>
      prev.map((item) =>
        item.scanId === scanId ? { ...item, documentDeleted: true } : item
      )
    );
    if (activeReport?.scanId === scanId) {
      setActiveReport((prev) => (prev ? { ...prev, documentDeleted: true } : null));
    }
  };

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900 flex flex-col">
      {/* 3-Zone Top Bar Contract */}
      <header className="bg-white border-b border-slate-200 sticky top-0 z-30">
        <div className="max-w-7xl mx-auto px-3 sm:px-6 py-3 flex items-center justify-between gap-2 sm:gap-4 lg:gap-6">
          {/* Zone 1: Single-line brand wordmark */}
          <button
            type="button"
            onClick={() => setActiveTab('bot')}
            className="inline-flex items-center gap-1.5 sm:gap-2 text-sm sm:text-lg font-bold text-slate-900 whitespace-nowrap shrink-0 py-1 pr-1 sm:pr-2"
          >
            <ShieldCheck className="w-4 h-4 sm:w-5 sm:h-5 text-sky-700 shrink-0" aria-hidden="true" />
            <span>{t.brandName}</span>
          </button>

          {/* Zone 2: Well-spaced single-line nav links */}
          <nav aria-label="Primary navigation" className="hidden lg:flex items-center gap-2 xl:gap-3 text-sm font-medium">
            {(
              [
                ['bot', t.navBot],
                ['history', t.navHistory],
                ['tips', t.navTips],
                ['about', t.navAbout],
                ['admin', t.navAdmin],
              ] as const
            ).map(([tabKey, label]) => (
              <button
                key={tabKey}
                type="button"
                onClick={() => setActiveTab(tabKey)}
                className={`px-3 py-2 rounded-lg whitespace-nowrap shrink-0 transition-colors ${
                  activeTab === tabKey
                    ? 'bg-sky-50 text-sky-800 font-semibold'
                    : 'text-slate-600 hover:text-slate-900 hover:bg-slate-100'
                }`}
              >
                {label}
              </button>
            ))}
          </nav>

          {/* Zone 3: Primary Auth / Profile Action */}
          <div className="flex items-center gap-2 shrink-0">
            {!authReady ? (
              <span className="px-3 py-2 text-xs text-slate-500 whitespace-nowrap">...</span>
            ) : activeAuthIdentity ? (
              <>
                <button
                  type="button"
                  onClick={() => setShowProfilePanel((prev) => !prev)}
                  aria-expanded={showProfilePanel}
                  className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 border border-slate-200 hover:bg-slate-50 rounded-lg transition-colors whitespace-nowrap max-w-[180px]"
                >
                  {activeAuthIdentity.photoURL ? (
                    <img
                      src={activeAuthIdentity.photoURL}
                      alt=""
                      referrerPolicy="no-referrer"
                      className="w-4 h-4 rounded-full object-cover shrink-0"
                    />
                  ) : (
                    <UserIcon className="w-3.5 h-3.5 text-slate-500 shrink-0" aria-hidden="true" />
                  )}
                  <span className="truncate">{activeAuthIdentity.displayName}</span>
                </button>
                <button
                  type="button"
                  onClick={() => void handleSignOut()}
                  className="px-3.5 py-2 text-xs font-medium text-slate-800 bg-slate-100 hover:bg-slate-200 rounded-lg transition-colors whitespace-nowrap shrink-0"
                >
                  {t.signOut}
                </button>
              </>
            ) : (
              <>
                <button
                  type="button"
                  onClick={() => {
                    setAuthError(null);
                    setAuthModalMode('login');
                  }}
                  className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-800 bg-white border border-slate-300 hover:bg-slate-50 rounded-lg transition-colors whitespace-nowrap shrink-0"
                >
                  <LogIn className="w-3.5 h-3.5 text-slate-600 shrink-0" aria-hidden="true" />
                  <span>{t.signInLabel}</span>
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setAuthError(null);
                    setAuthModalMode('register');
                  }}
                  className="hidden sm:inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-white bg-sky-700 hover:bg-sky-800 rounded-lg transition-colors whitespace-nowrap shrink-0"
                >
                  <UserPlus className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                  <span>{t.registerLabel}</span>
                </button>
              </>
            )}
          </div>
        </div>

        {/* Tablet & Mobile navigation strip with explicit padding and gap */}
        <nav
          aria-label="Mobile navigation"
          className="lg:hidden border-t border-slate-100 px-4 py-2 flex flex-wrap items-center gap-2 text-xs sm:text-sm font-medium"
        >
          {(
            [
              ['bot', t.navBot],
              ['history', t.navHistory],
              ['tips', t.navTips],
              ['about', t.navAbout],
              ['admin', t.navAdmin],
            ] as const
          ).map(([tabKey, label]) => (
            <button
              key={tabKey}
              type="button"
              onClick={() => setActiveTab(tabKey)}
              className={`px-3 py-1.5 rounded-lg whitespace-nowrap shrink-0 transition-colors ${
                activeTab === tabKey
                  ? 'bg-sky-50 text-sky-800 font-semibold'
                  : 'text-slate-600 hover:bg-slate-100'
              }`}
            >
              {label}
            </button>
          ))}
        </nav>
      </header>

      {/* Main Content */}
      <main className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 py-6 space-y-6">
        {authError && authModalMode === null && (
          <div
            role="alert"
            className="text-xs text-red-700 bg-red-50 border border-red-200 rounded-lg p-3 flex items-center justify-between gap-2"
          >
            <span>{authError}</span>
            <button
              type="button"
              onClick={() => setAuthError(null)}
              aria-label="Dismiss auth error"
              className="text-red-600 hover:text-red-800"
            >
              <X className="w-3.5 h-3.5" aria-hidden="true" />
            </button>
          </div>
        )}

        {verificationNotice && user && !user.emailVerified && (
          <div
            role="status"
            className="text-xs text-amber-900 bg-amber-50 border border-amber-200 rounded-lg p-3.5 flex flex-wrap items-center justify-between gap-3"
          >
            <span>{verificationNotice}</span>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => void handleResendVerification()}
                className="px-2.5 py-1 bg-white border border-amber-300 rounded-md font-medium text-amber-900 hover:bg-amber-100"
              >
                {t.profileLabels.resendVerification}
              </button>
              <button
                type="button"
                onClick={() => void handleRefreshVerification()}
                className="px-2.5 py-1 bg-amber-900 text-white rounded-md font-medium hover:bg-amber-800"
              >
                {t.profileLabels.refreshVerification}
              </button>
            </div>
          </div>
        )}

        {dbError && (
          <div
            role="alert"
            className="text-xs text-amber-800 bg-amber-50 border border-amber-200 rounded-lg p-3 flex items-center justify-between gap-2"
          >
            <span>{dbError}</span>
            <button
              type="button"
              onClick={() => setDbError(null)}
              aria-label="Dismiss database notice"
              className="text-amber-700 hover:text-amber-900"
            >
              <X className="w-3.5 h-3.5" aria-hidden="true" />
            </button>
          </div>
        )}

        {isSuspended && (
          <div
            role="alert"
            className="text-xs text-red-800 bg-red-50 border border-red-200 rounded-lg p-3.5 flex items-center gap-2.5"
          >
            <AlertTriangle className="w-4 h-4 text-red-700 shrink-0" aria-hidden="true" />
            <span>
              {language === 'km'
                ? 'គណនីរបស់អ្នកត្រូវបានផ្អាកបណ្តោះអាសន្ន។ ការរក្សាទុក និងការលុបប្រវត្តិស្កេនលើ Cloud ត្រូវបានបិទ។'
                : 'Your account is currently suspended. Cloud scan history writes and deletions are disabled.'}
            </span>
          </div>
        )}

        {/* User Account & Profile Drawer */}
        {showProfilePanel && activeAuthIdentity && (
          <section
            aria-label={t.profileTitle}
            className="bg-white border border-slate-200 rounded-xl p-5 space-y-4"
          >
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2.5">
                {activeAuthIdentity.photoURL && (
                  <img
                    src={activeAuthIdentity.photoURL}
                    alt=""
                    referrerPolicy="no-referrer"
                    className="w-7 h-7 rounded-full object-cover border border-slate-200"
                  />
                )}
                <h2 className="text-sm font-semibold text-slate-900">{t.profileTitle}</h2>
              </div>
              <button
                type="button"
                onClick={() => setShowProfilePanel(false)}
                aria-label={t.profileLabels.closePanel}
                className="text-slate-400 hover:text-slate-700"
              >
                <X className="w-4 h-4" aria-hidden="true" />
              </button>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 text-xs">
              <div>
                <span className="text-slate-500 block">{t.profileLabels.name}</span>
                <span className="font-medium text-slate-900">
                  {activeAuthIdentity.displayName}
                </span>
              </div>
              <div>
                <span className="text-slate-500 block">{t.profileLabels.email}</span>
                <span className="font-mono text-slate-800 break-all">{activeAuthIdentity.email}</span>
              </div>
              <div>
                <span className="text-slate-500 block">{t.profileLabels.status}</span>
                <span
                  className={`font-semibold ${
                    isSuspended ? 'text-red-700' : 'text-emerald-700'
                  }`}
                >
                  {isSuspended ? t.accountStatusSuspended : t.accountStatusActive}
                </span>
              </div>
              <div>
                <span className="text-slate-500 block">{t.profileLabels.cloudDb}</span>
                <span className="inline-flex items-center gap-1 font-mono text-slate-700">
                  <Database className="w-3.5 h-3.5 text-sky-700" aria-hidden="true" />
                  {dbHealth ?? 'checking'}
                </span>
              </div>
            </div>
          </section>
        )}

        {/* First-Interaction Language Selection Gate (skippable via ?autostart=1) */}
        {showLanguageGate && (
          <section
            aria-label="Language selection"
            className="bg-white border border-slate-200 rounded-xl p-6 flex flex-col sm:flex-row sm:items-center justify-between gap-4"
          >
            <div className="space-y-1">
              <h2 className="text-base font-semibold text-slate-900">
                {t.welcomeTitle} · សូមស្វាគមន៍
              </h2>
              <p className="text-sm text-slate-600">{t.welcomePrompt}</p>
            </div>
            <div className="flex items-center gap-3 shrink-0">
              <button
                type="button"
                onClick={() => void handleLanguageChange('en')}
                className="px-4 py-2 text-sm font-medium bg-slate-900 text-white rounded-lg hover:bg-slate-800 transition-colors whitespace-nowrap"
              >
                EN · English
              </button>
              <button
                type="button"
                onClick={() => void handleLanguageChange('km')}
                className="px-4 py-2 text-sm font-medium border border-slate-300 bg-white text-slate-900 rounded-lg hover:bg-slate-50 transition-colors whitespace-nowrap"
              >
                KH · ភាសាខ្មែរ
              </button>
            </div>
          </section>
        )}

        {/* Real-time API Status Strip */}
        <ApiStatusStrip language={language} />

        {activeTab === 'bot' && (
          <TelegramBotWorkspace
            language={language}
            currentUser={user}
            sessionScans={history}
            onChangeLanguage={(l) => void handleLanguageChange(l)}
            onNavigateTab={setActiveTab}
            onScanComplete={(rep) => void handleScanComplete(rep)}
            activeReport={activeReport}
            onRequestDeleteDoc={(id) => void handleRequestDeleteDoc(id)}
          />
        )}

        {activeTab === 'history' && (
          <ScanHistoryView
            language={language}
            scans={history}
            isSignedIn={Boolean(activeAuthIdentity)}
            isSuspended={isSuspended}
            loading={historyLoading}
            signingIn={signingIn}
            authError={authError}
            onSelectScan={(rec) => {
              setActiveReport(reportCache[rec.scanId] ?? toFullReport(rec));
              setActiveTab('bot');
            }}
            onDeleteScan={(id) => void handleDeleteScan(id)}
            onClearAll={() => void handleClearAll()}
            onMarkDocDeleted={(id) => void handleRequestDeleteDoc(id)}
            onLogin={handleEmailSignIn}
            onRegister={handleEmailRegister}
          />
        )}

        {(activeTab === 'tips' || activeTab === 'about') && (
          <TipsAndAboutView
            mode={activeTab}
            language={language}
            onChangeLanguage={(l) => void handleLanguageChange(l)}
          />
        )}

        {activeTab === 'admin' && (
          <AdminDashboardView
            language={language}
            currentUser={user}
            localSessionScans={history}
            signingIn={signingIn}
            authError={authError}
            onChangeLanguage={(l) => void handleLanguageChange(l)}
            onLogin={handleEmailSignIn}
            onRegister={handleEmailRegister}
            onSignOut={handleSignOut}
          />
        )}
      </main>

      {/* Email/Password Authentication Modal */}
      {authModalMode && !activeAuthIdentity && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="auth-modal-heading"
          className="fixed inset-0 z-50 bg-slate-900/40 flex items-center justify-center p-4"
        >
          <div className="bg-white border border-slate-200 rounded-xl max-w-md w-full p-6 space-y-4 shadow-xl">
            <div className="flex items-center justify-between gap-2">
              <h2 id="auth-modal-heading" className="text-base font-semibold text-slate-900">
                {authModalMode === 'login' ? t.auth.loginTitle : t.auth.registerTitle}
              </h2>
              <button
                type="button"
                onClick={() => {
                  setAuthModalMode(null);
                  setAuthError(null);
                }}
                aria-label={t.auth.closeModal}
                className="text-slate-400 hover:text-slate-700"
              >
                <X className="w-4 h-4" aria-hidden="true" />
              </button>
            </div>
            <AuthFormCard
              language={language}
              initialMode={authModalMode}
              loading={signingIn}
              errorMessage={authError}
              onModeChange={setAuthModalMode}
              onLogin={handleEmailSignIn}
              onRegister={handleEmailRegister}
            />
          </div>
        </div>
      )}

      <footer className="border-t border-slate-200 bg-white py-4 px-6 text-center text-xs text-slate-500">
        {t.brandName} · {t.tagline}
      </footer>
    </div>
  );
}

export default function App() {
  return (
    <ErrorBoundary>
      <AppShell />
    </ErrorBoundary>
  );
}
