import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { User } from 'firebase/auth';
import {
  Activity,
  Check,
  ChevronDown,
  Globe,
  Lock,
  LogOut,
  RefreshCw,
  Search,
  X,
} from 'lucide-react';
import type {
  ApiAvailabilityStatus,
  ApiServiceTelemetry,
  Language,
  RiskLevel,
  ScanType,
  StoredScanRecord,
  SystemLogRecord,
  UserProfileRecord,
} from '../shared/types';
import { TRANSLATIONS } from '../shared/i18n';
import {
  ADMIN_EMAIL,
  fetchAdminSnapshot,
  toggleUserStatusByAdmin,
} from '../lib/firestoreStore';
import { AuthFormCard } from './AuthFormCard';

interface AdminDashboardViewProps {
  language: Language;
  currentUser: User | null;
  localSessionScans: StoredScanRecord[];
  signingIn?: boolean;
  authError?: string | null;
  onChangeLanguage: (lang: Language) => void;
  onLogin: (email: string, password: string) => Promise<void>;
  onRegister: (name: string, email: string, password: string) => Promise<void>;
  onSignOut: () => Promise<void>;
}

const PAGE_SIZE = 10;

function getStatusBadgeClass(status: ApiAvailabilityStatus): string {
  switch (status) {
    case 'Available':
      return 'text-emerald-700 bg-emerald-50 border-emerald-200';
    case 'Unavailable':
      return 'text-slate-600 bg-slate-100 border-slate-200';
    case 'Error':
      return 'text-red-700 bg-red-50 border-red-200';
    case 'Checking':
    default:
      return 'text-amber-700 bg-amber-50 border-amber-200';
  }
}

interface AdminLanguageDropdownProps {
  language: Language;
  onChangeLanguage: (lang: Language) => void;
}

const AdminLanguageDropdown: React.FC<AdminLanguageDropdownProps> = ({
  language,
  onChangeLanguage,
}) => {
  const a = TRANSLATIONS[language].admin;
  const [open, setOpen] = useState(false);
  const containerRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!open) return;
    const handleOutside = (event: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(event.target as Node)) {
        setOpen(false);
      }
    };
    const handleEscape = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setOpen(false);
      }
    };
    document.addEventListener('mousedown', handleOutside);
    document.addEventListener('keydown', handleEscape);
    return () => {
      document.removeEventListener('mousedown', handleOutside);
      document.removeEventListener('keydown', handleEscape);
    };
  }, [open]);

  const handleSelect = (nextLang: Language) => {
    setOpen(false);
    if (nextLang !== language) {
      onChangeLanguage(nextLang);
    }
  };

  return (
    <div ref={containerRef} className="relative">
      <button
        type="button"
        data-testid="admin-language-button"
        aria-haspopup="menu"
        aria-expanded={open}
        aria-label={a.languageSwitcherLabel}
        onClick={() => setOpen((prev) => !prev)}
        className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium bg-white border border-slate-300 rounded-lg text-slate-800 hover:bg-slate-50 transition-colors whitespace-nowrap"
      >
        <Globe className="w-3.5 h-3.5 text-sky-700 shrink-0" aria-hidden="true" />
        <span>{a.languageSwitcherLabel}</span>
        <ChevronDown
          className={`w-3.5 h-3.5 text-slate-500 transition-transform ${open ? 'rotate-180' : ''}`}
          aria-hidden="true"
        />
      </button>

      {open && (
        <div
          role="menu"
          data-testid="admin-language-menu"
          aria-label={a.languageSwitcherLabel}
          className="absolute right-0 mt-1.5 w-48 bg-white border border-slate-200 rounded-lg shadow-lg py-1 z-40"
        >
          <button
            type="button"
            role="menuitemradio"
            aria-checked={language === 'km'}
            data-testid="admin-lang-option-km"
            onClick={() => handleSelect('km')}
            className={`w-full px-3 py-2 text-left text-xs flex items-center justify-between gap-2 transition-colors ${
              language === 'km'
                ? 'bg-sky-50 text-sky-900 font-semibold'
                : 'text-slate-700 hover:bg-slate-50'
            }`}
          >
            <span className="inline-flex items-center gap-2">
              <span aria-hidden="true">🇰🇭</span>
              <span>{a.languageOptionKm}</span>
            </span>
            {language === 'km' && <Check className="w-3.5 h-3.5 text-sky-700 shrink-0" aria-hidden="true" />}
          </button>
          <button
            type="button"
            role="menuitemradio"
            aria-checked={language === 'en'}
            data-testid="admin-lang-option-en"
            onClick={() => handleSelect('en')}
            className={`w-full px-3 py-2 text-left text-xs flex items-center justify-between gap-2 transition-colors ${
              language === 'en'
                ? 'bg-sky-50 text-sky-900 font-semibold'
                : 'text-slate-700 hover:bg-slate-50'
            }`}
          >
            <span className="inline-flex items-center gap-2">
              <span aria-hidden="true">🇬🇧</span>
              <span>{a.languageOptionEn}</span>
            </span>
            {language === 'en' && <Check className="w-3.5 h-3.5 text-sky-700 shrink-0" aria-hidden="true" />}
          </button>
        </div>
      )}
    </div>
  );
};

export const AdminDashboardView: React.FC<AdminDashboardViewProps> = ({
  language,
  currentUser,
  localSessionScans,
  signingIn = false,
  authError = null,
  onChangeLanguage,
  onLogin,
  onRegister,
  onSignOut,
}) => {
  const t = TRANSLATIONS[language];
  const a = t.admin;

  const isAuthorizedAdmin =
    Boolean(currentUser?.emailVerified) &&
    currentUser?.email?.toLowerCase() === ADMIN_EMAIL.toLowerCase();

  const [tab, setTab] = useState<'overview' | 'reports' | 'users' | 'apis' | 'logs' | 'settings'>('overview');
  const [users, setUsers] = useState<UserProfileRecord[]>([]);
  const [scans, setScans] = useState<StoredScanRecord[]>([]);
  const [logs, setLogs] = useState<SystemLogRecord[]>([]);
  const [apiServices, setApiServices] = useState<ApiServiceTelemetry[]>([]);
  const [loading, setLoading] = useState(false);
  const [probing, setProbing] = useState(false);
  const [togglingUid, setTogglingUid] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);

  // Filters & Pagination
  const [userSearch, setUserSearch] = useState('');
  const [userStatusFilter, setUserStatusFilter] = useState<'all' | 'active' | 'suspended'>('all');
  const [usersPage, setUsersPage] = useState(1);

  const [reportSearch, setReportSearch] = useState('');
  const [reportCategoryFilter, setReportCategoryFilter] = useState<'ALL' | ScanType>('ALL');
  const [reportRiskFilter, setReportRiskFilter] = useState<'ALL' | RiskLevel>('ALL');
  const [reportsPage, setReportsPage] = useState(1);

  // Confirmation modal for user status toggle
  const [pendingToggleUser, setPendingToggleUser] = useState<UserProfileRecord | null>(null);

  const loadTelemetry = useCallback(async () => {
    try {
      if (isAuthorizedAdmin && currentUser) {
        const token = await currentUser.getIdToken();
        const res = await fetch('/api/admin/telemetry', {
          headers: { Authorization: `Bearer ${token}` },
        });
        if (!res.ok) {
          throw new Error(`Telemetry API returned HTTP ${res.status}`);
        }
        const data = (await res.json()) as { services?: ApiServiceTelemetry[] };
        setApiServices(data.services ?? []);
        return;
      }

      const res = await fetch('/api/telemetry/status');
      if (res.ok) {
        const data = (await res.json()) as { services?: ApiServiceTelemetry[] };
        setApiServices(data.services ?? []);
      }
    } catch {
      setErrorMsg(TRANSLATIONS[language].admin.notifications.telemetryError);
    }
  }, [currentUser, isAuthorizedAdmin, language]);

  const loadAdminData = useCallback(async () => {
    setLoading(true);
    setErrorMsg(null);
    await loadTelemetry();
    if (!isAuthorizedAdmin) {
      setLoading(false);
      return;
    }
    try {
      const snap = await fetchAdminSnapshot();
      setUsers(snap.users);
      setScans(snap.scans);
      setLogs(snap.logs);
    } catch {
      setErrorMsg(TRANSLATIONS[language].admin.notifications.recordsError);
    } finally {
      setLoading(false);
    }
  }, [isAuthorizedAdmin, loadTelemetry, language]);

  useEffect(() => {
    void loadAdminData();
  }, [loadAdminData]);

  const handleProbeConnections = async () => {
    if (!currentUser || !isAuthorizedAdmin) return;
    setProbing(true);
    setErrorMsg(null);
    setSuccessMsg(null);
    try {
      const token = await currentUser.getIdToken();
      const res = await fetch('/api/admin/telemetry/probe', {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}` },
      });
      if (!res.ok) {
        throw new Error(`API probe failed with HTTP ${res.status}`);
      }
      const data = (await res.json()) as { services?: ApiServiceTelemetry[] };
      if (data.services) {
        setApiServices(data.services);
      }
      setSuccessMsg(a.notifications.probeSuccess);
    } catch {
      setErrorMsg(a.notifications.probeError);
    } finally {
      setProbing(false);
    }
  };

  const confirmToggleUser = async () => {
    if (!pendingToggleUser) return;
    const u = pendingToggleUser;
    if (u.email.toLowerCase() === ADMIN_EMAIL.toLowerCase()) {
      setPendingToggleUser(null);
      return;
    }
    const nextStatus = u.accountStatus === 'active' ? 'suspended' : 'active';
    setTogglingUid(u.uid);
    setErrorMsg(null);
    setSuccessMsg(null);
    try {
      await toggleUserStatusByAdmin(u.uid, nextStatus);
      setUsers((prev) =>
        prev.map((row) =>
          row.uid === u.uid ? { ...row, accountStatus: nextStatus } : row
        )
      );
      setSuccessMsg(a.userMgmt.statusUpdatedSuccess);
    } catch {
      setErrorMsg(a.notifications.userToggleError);
    } finally {
      setTogglingUid(null);
      setPendingToggleUser(null);
    }
  };

  const effectiveScans = scans.length > 0 ? scans : localSessionScans;

  const filteredUsers = useMemo(() => {
    const q = userSearch.trim().toLowerCase();
    return users.filter((u) => {
      if (userStatusFilter !== 'all' && u.accountStatus !== userStatusFilter) return false;
      if (!q) return true;
      return u.username.toLowerCase().includes(q) || u.email.toLowerCase().includes(q);
    });
  }, [users, userSearch, userStatusFilter]);

  const totalUserPages = Math.max(1, Math.ceil(filteredUsers.length / PAGE_SIZE));
  const safeUsersPage = Math.min(usersPage, totalUserPages);
  const pagedUsers = filteredUsers.slice((safeUsersPage - 1) * PAGE_SIZE, safeUsersPage * PAGE_SIZE);

  const filteredReports = useMemo(() => {
    const q = reportSearch.trim().toLowerCase();
    return effectiveScans.filter((s) => {
      if (reportCategoryFilter !== 'ALL' && s.scanType !== reportCategoryFilter) return false;
      if (reportRiskFilter !== 'ALL' && s.riskLevel !== reportRiskFilter) return false;
      if (!q) return true;
      return (
        s.targetSummary.toLowerCase().includes(q) ||
        s.scanId.toLowerCase().includes(q) ||
        s.detectionStatus.toLowerCase().includes(q)
      );
    });
  }, [effectiveScans, reportSearch, reportCategoryFilter, reportRiskFilter]);

  const totalReportPages = Math.max(1, Math.ceil(filteredReports.length / PAGE_SIZE));
  const safeReportsPage = Math.min(reportsPage, totalReportPages);
  const pagedReports = filteredReports.slice(
    (safeReportsPage - 1) * PAGE_SIZE,
    safeReportsPage * PAGE_SIZE
  );

  if (!currentUser || !isAuthorizedAdmin) {
    return (
      <section
        aria-label={a.authGateTitle}
        data-testid="admin-auth-gate"
        className="space-y-4"
      >
        {/* Admin Console Top Bar with Language Switcher */}
        <div className="bg-white border border-slate-200 rounded-xl px-5 py-3.5 flex flex-wrap items-center justify-between gap-3">
          <span className="text-sm font-semibold text-slate-900">{a.dashboardHeading}</span>
          <AdminLanguageDropdown language={language} onChangeLanguage={onChangeLanguage} />
        </div>

        <div className="bg-white border border-slate-200 rounded-xl p-8 max-w-xl mx-auto text-center space-y-5">
          <Lock className="w-8 h-8 text-slate-500 mx-auto" aria-hidden="true" />
          <div className="space-y-2">
            <h1 className="text-xl font-semibold text-slate-900">{a.authGateTitle}</h1>
            <p className="text-sm text-slate-600">{a.authGateDesc}</p>
          </div>

          {!currentUser ? (
            <AuthFormCard
              language={language}
              initialMode="login"
              loading={signingIn}
              errorMessage={authError}
              onLogin={onLogin}
              onRegister={onRegister}
            />
          ) : (
            <div className="space-y-3">
              <p className="text-xs text-red-700 font-medium">
                {a.signedInAs} {currentUser.email}. {a.adminRequired}
              </p>
              <button
                type="button"
                onClick={() => void onSignOut()}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium bg-slate-100 hover:bg-slate-200 text-slate-800 rounded-lg transition-colors"
              >
                <LogOut className="w-3.5 h-3.5" aria-hidden="true" />
                {a.logoutLabel}
              </button>
            </div>
          )}

          {/* Public API readiness preview without exposing sensitive user records */}
          {apiServices.length > 0 && (
            <div className="border-t border-slate-200 pt-5 text-left space-y-2">
              <h2 className="text-xs font-semibold text-slate-500 uppercase">
                {a.apiReadiness}
              </h2>
              <div className="divide-y divide-slate-100 border border-slate-200 rounded-lg text-xs">
                {apiServices.map((s) => (
                  <div key={s.name} className="px-3 py-2.5 flex items-center justify-between gap-2">
                    <div>
                      <span className="font-medium text-slate-800 block">{s.name}</span>
                      {s.statusReason && (
                        <span className="text-[11px] text-slate-500">{s.statusReason}</span>
                      )}
                    </div>
                    <span
                      className={`px-2 py-0.5 rounded border font-medium shrink-0 ${getStatusBadgeClass(
                        s.status
                      )}`}
                    >
                      {t.apiStatuses[s.status]}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </section>
    );
  }

  const now = Date.now();
  const dailyScans = effectiveScans.filter((s) => now - s.createdAtMs < 86_400_000).length;
  const highCriticalScans = effectiveScans.filter((s) => s.riskScore >= 61).length;
  const urlScans = effectiveScans.filter((s) => s.scanType === 'url').length;
  const docScans = effectiveScans.filter((s) => s.scanType === 'document').length;
  const imgScans = effectiveScans.filter((s) => s.scanType === 'image').length;
  const msgScans = effectiveScans.filter((s) => s.scanType === 'message').length;
  const qrScans = effectiveScans.filter((s) => s.scanType === 'qr').length;

  return (
    <section aria-label={a.dashboardHeading} data-testid="admin-dashboard" className="space-y-6">
      {/* Header & Top Navigation Bar */}
      <div className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="min-w-0">
            <h1 className="text-xl font-semibold text-slate-900">{a.consoleTitle}</h1>
            <p className="text-xs text-slate-500 mt-0.5 break-all">
              {a.administratorLabel}: {currentUser.email} · {a.roleLabel}: {a.superAdminRole}
            </p>
          </div>

          {/* Right Action Cluster: Language Switcher, Refresh, Logout */}
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <AdminLanguageDropdown language={language} onChangeLanguage={onChangeLanguage} />
            <button
              type="button"
              onClick={() => void loadAdminData()}
              disabled={loading}
              aria-label={a.refresh}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium border border-slate-300 rounded-lg text-slate-700 hover:bg-slate-50 transition-colors whitespace-nowrap"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
              <span>{a.refresh}</span>
            </button>
            <button
              type="button"
              onClick={() => void onSignOut()}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium bg-slate-100 hover:bg-slate-200 text-slate-800 rounded-lg transition-colors whitespace-nowrap"
            >
              <LogOut className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{a.logoutLabel}</span>
            </button>
          </div>
        </div>

        {/* Section Tabs */}
        <nav aria-label={a.dashboardHeading} className="flex flex-wrap items-center gap-1 p-1 bg-slate-100 rounded-lg w-fit max-w-full">
          {(
            [
              ['overview', a.tabs.overview],
              ['reports', a.tabs.reports],
              ['users', a.tabs.users],
              ['apis', a.tabs.apis],
              ['logs', a.tabs.logs],
              ['settings', a.tabs.settings],
            ] as const
          ).map(([id, label]) => (
            <button
              key={id}
              type="button"
              onClick={() => setTab(id)}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                tab === id
                  ? 'bg-white text-slate-900 shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              {label}
            </button>
          ))}
        </nav>
      </div>

      {errorMsg && (
        <div
          role="alert"
          className="text-xs text-red-700 bg-red-50 border border-red-200 rounded-lg p-3 flex items-center justify-between gap-2"
        >
          <span>{errorMsg}</span>
          <button
            type="button"
            onClick={() => setErrorMsg(null)}
            aria-label={a.userMgmt.cancelButton}
            className="text-red-600 hover:text-red-800"
          >
            <X className="w-3.5 h-3.5" aria-hidden="true" />
          </button>
        </div>
      )}

      {successMsg && (
        <div
          role="status"
          className="text-xs text-emerald-800 bg-emerald-50 border border-emerald-200 rounded-lg p-3 flex items-center justify-between gap-2"
        >
          <span>{successMsg}</span>
          <button
            type="button"
            onClick={() => setSuccessMsg(null)}
            aria-label={a.userMgmt.cancelButton}
            className="text-emerald-700 hover:text-emerald-900"
          >
            <X className="w-3.5 h-3.5" aria-hidden="true" />
          </button>
        </div>
      )}

      {/* 4-Column KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-white border border-slate-200 rounded-xl p-5">
          <p className="text-xs text-slate-500">{a.kpi.totalUsers}</p>
          <p className="mt-1 text-2xl font-semibold text-slate-900 font-mono tabular-nums">
            {users.length}
          </p>
        </div>
        <div className="bg-white border border-slate-200 rounded-xl p-5">
          <p className="text-xs text-slate-500">{a.kpi.totalScans}</p>
          <p className="mt-1 text-2xl font-semibold text-slate-900 font-mono tabular-nums">
            {effectiveScans.length}
          </p>
        </div>
        <div className="bg-white border border-slate-200 rounded-xl p-5">
          <p className="text-xs text-slate-500">{a.kpi.scans24h}</p>
          <p className="mt-1 text-2xl font-semibold text-slate-900 font-mono tabular-nums">
            {dailyScans}
          </p>
        </div>
        <div className="bg-white border border-slate-200 rounded-xl p-5">
          <p className="text-xs text-slate-500">{a.kpi.highCritical}</p>
          <p className="mt-1 text-2xl font-semibold text-red-700 font-mono tabular-nums">
            {highCriticalScans}
          </p>
        </div>
      </div>

      {tab === 'overview' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          {/* Breakdown by Scan Type */}
          <div className="lg:col-span-4 bg-white border border-slate-200 rounded-xl p-5 space-y-4">
            <h2 className="text-sm font-semibold text-slate-900">{a.byCategory}</h2>
            <div className="divide-y divide-slate-100 text-sm">
              {(
                [
                  [t.scanTypeLabels.url, urlScans],
                  [t.scanTypeLabels.document, docScans],
                  [t.scanTypeLabels.image, imgScans],
                  [t.scanTypeLabels.message, msgScans],
                  [t.scanTypeLabels.qr, qrScans],
                ] as const
              ).map(([label, count]) => (
                <div key={label} className="py-2.5 flex items-center justify-between">
                  <span className="text-slate-600">{label}</span>
                  <span className="font-mono tabular-nums font-semibold text-slate-900">
                    {count}
                  </span>
                </div>
              ))}
            </div>
          </div>

          {/* Recent Scan Activities */}
          <div className="lg:col-span-8 bg-white border border-slate-200 rounded-xl p-5 space-y-4">
            <h2 className="text-sm font-semibold text-slate-900">{a.recentActivity}</h2>
            {effectiveScans.length === 0 ? (
              <p className="text-sm text-slate-500">{a.noScans}</p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-slate-200 text-slate-500">
                      <th className="py-2 pr-3 font-medium">{a.table.scanId}</th>
                      <th className="py-2 pr-3 font-medium">{a.table.type}</th>
                      <th className="py-2 pr-3 font-medium">{a.table.target}</th>
                      <th className="py-2 pr-3 font-medium">{a.table.status}</th>
                      <th className="py-2 text-right font-medium">{a.table.score}</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {effectiveScans.slice(0, 12).map((s) => (
                      <tr key={s.scanId}>
                        <td className="py-2.5 pr-3 font-mono text-slate-500 whitespace-nowrap">{s.scanId}</td>
                        <td className="py-2.5 pr-3 text-slate-700 whitespace-nowrap">
                          {t.scanTypeLabels[s.scanType]}
                        </td>
                        <td title={s.targetSummary} className="py-2.5 pr-3 min-w-[160px] max-w-xs break-words text-slate-900 font-medium">
                          {s.targetSummary}
                        </td>
                        <td className="py-2.5 pr-3 font-medium text-slate-700 whitespace-nowrap">
                          {t.detectionStatuses[s.detectionStatus]}
                        </td>
                        <td className="py-2.5 text-right font-mono tabular-nums font-semibold text-slate-900">
                          {s.riskScore}/100
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}

      {tab === 'reports' && (
        <div className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
          <h2 className="text-sm font-semibold text-slate-900">{a.reportsTitle}</h2>

          {/* Search & Filter Toolbar */}
          <div className="flex flex-col sm:flex-row gap-3">
            <div className="relative flex-1">
              <Search
                className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
                aria-hidden="true"
              />
              <label htmlFor="admin-reports-search" className="sr-only">
                {a.searchReportsPlaceholder}
              </label>
              <input
                id="admin-reports-search"
                type="text"
                value={reportSearch}
                onChange={(e) => {
                  setReportSearch(e.target.value);
                  setReportsPage(1);
                }}
                placeholder={a.searchReportsPlaceholder}
                className="w-full pl-9 pr-3 py-2 text-xs border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-sky-600"
              />
            </div>
            <select
              aria-label={a.allCategories}
              value={reportCategoryFilter}
              onChange={(e) => {
                setReportCategoryFilter(e.target.value as 'ALL' | ScanType);
                setReportsPage(1);
              }}
              className="px-3 py-2 text-xs border border-slate-300 rounded-lg bg-white text-slate-800 focus:outline-none focus:ring-2 focus:ring-sky-600"
            >
              <option value="ALL">{a.allCategories}</option>
              <option value="url">{t.scanTypeLabels.url}</option>
              <option value="document">{t.scanTypeLabels.document}</option>
              <option value="image">{t.scanTypeLabels.image}</option>
              <option value="message">{t.scanTypeLabels.message}</option>
              <option value="qr">{t.scanTypeLabels.qr}</option>
            </select>
            <select
              aria-label={a.allRiskLevels}
              value={reportRiskFilter}
              onChange={(e) => {
                setReportRiskFilter(e.target.value as 'ALL' | RiskLevel);
                setReportsPage(1);
              }}
              className="px-3 py-2 text-xs border border-slate-300 rounded-lg bg-white text-slate-800 focus:outline-none focus:ring-2 focus:ring-sky-600"
            >
              <option value="ALL">{a.allRiskLevels}</option>
              <option value="LOW">{t.riskLevels.LOW}</option>
              <option value="POTENTIALLY_SUSPICIOUS">{t.riskLevels.POTENTIALLY_SUSPICIOUS}</option>
              <option value="MEDIUM">{t.riskLevels.MEDIUM}</option>
              <option value="HIGH">{t.riskLevels.HIGH}</option>
              <option value="CRITICAL">{t.riskLevels.CRITICAL}</option>
              <option value="INCONCLUSIVE">{t.riskLevels.INCONCLUSIVE}</option>
            </select>
          </div>

          {filteredReports.length === 0 ? (
            <p className="text-sm text-slate-500 py-4">
              {effectiveScans.length === 0 ? a.noScans : a.noMatchingReports}
            </p>
          ) : (
            <>
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-slate-200 text-slate-500">
                      <th className="py-2.5 pr-4 font-medium">{a.table.scanId}</th>
                      <th className="py-2.5 pr-4 font-medium">{a.table.type}</th>
                      <th className="py-2.5 pr-4 font-medium">{a.table.target}</th>
                      <th className="py-2.5 pr-4 font-medium">{a.table.status}</th>
                      <th className="py-2.5 pr-4 font-medium text-right">{a.table.score}</th>
                      <th className="py-2.5 font-medium">{a.table.date}</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {pagedReports.map((s) => (
                      <tr key={s.scanId}>
                        <td className="py-2.5 pr-4 font-mono text-slate-500 whitespace-nowrap">{s.scanId}</td>
                        <td className="py-2.5 pr-4 text-slate-700 whitespace-nowrap">
                          {t.scanTypeLabels[s.scanType]}
                        </td>
                        <td title={s.targetSummary} className="py-2.5 pr-4 min-w-[160px] max-w-sm break-words text-slate-900 font-medium">
                          {s.targetSummary}
                        </td>
                        <td className="py-2.5 pr-4 font-medium text-slate-700 whitespace-nowrap">
                          {t.detectionStatuses[s.detectionStatus]}
                        </td>
                        <td className="py-2.5 pr-4 text-right font-mono tabular-nums font-semibold text-slate-900">
                          {s.riskScore}/100
                        </td>
                        <td className="py-2.5 text-slate-500 tabular-nums whitespace-nowrap">
                          {new Date(s.createdAtMs).toLocaleString()}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-slate-100 text-xs text-slate-600">
                <span>
                  {a.pagination.showing} {(safeReportsPage - 1) * PAGE_SIZE + 1}–
                  {Math.min(safeReportsPage * PAGE_SIZE, filteredReports.length)} {a.pagination.of}{' '}
                  {filteredReports.length}
                </span>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    disabled={safeReportsPage <= 1}
                    onClick={() => setReportsPage((p) => Math.max(1, p - 1))}
                    className="px-2.5 py-1 border border-slate-300 rounded-md hover:bg-slate-50 disabled:opacity-40"
                  >
                    {a.pagination.previous}
                  </button>
                  <span className="tabular-nums">
                    {a.pagination.page} {safeReportsPage}/{totalReportPages}
                  </span>
                  <button
                    type="button"
                    disabled={safeReportsPage >= totalReportPages}
                    onClick={() => setReportsPage((p) => Math.min(totalReportPages, p + 1))}
                    className="px-2.5 py-1 border border-slate-300 rounded-md hover:bg-slate-50 disabled:opacity-40"
                  >
                    {a.pagination.next}
                  </button>
                </div>
              </div>
            </>
          )}
        </div>
      )}

      {tab === 'users' && (
        <div className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
          <h2 className="text-sm font-semibold text-slate-900">{a.userMgmt.title}</h2>

          <div className="flex flex-col sm:flex-row gap-3">
            <div className="relative flex-1">
              <Search
                className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
                aria-hidden="true"
              />
              <label htmlFor="admin-users-search" className="sr-only">
                {a.userMgmt.searchPlaceholder}
              </label>
              <input
                id="admin-users-search"
                type="text"
                value={userSearch}
                onChange={(e) => {
                  setUserSearch(e.target.value);
                  setUsersPage(1);
                }}
                placeholder={a.userMgmt.searchPlaceholder}
                className="w-full pl-9 pr-3 py-2 text-xs border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-sky-600"
              />
            </div>
            <select
              aria-label={a.userMgmt.allStatuses}
              value={userStatusFilter}
              onChange={(e) => {
                setUserStatusFilter(e.target.value as 'all' | 'active' | 'suspended');
                setUsersPage(1);
              }}
              className="px-3 py-2 text-xs border border-slate-300 rounded-lg bg-white text-slate-800 focus:outline-none focus:ring-2 focus:ring-sky-600"
            >
              <option value="all">{a.userMgmt.allStatuses}</option>
              <option value="active">{t.accountStatusActive}</option>
              <option value="suspended">{t.accountStatusSuspended}</option>
            </select>
          </div>

          {filteredUsers.length === 0 ? (
            <p className="text-sm text-slate-500 py-4">
              {users.length === 0 ? a.userMgmt.noUsers : a.userMgmt.noMatchingUsers}
            </p>
          ) : (
            <>
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-sm">
                  <thead>
                    <tr className="border-b border-slate-200 text-xs text-slate-500">
                      <th className="py-2.5 pr-4 font-medium">{a.table.username}</th>
                      <th className="py-2.5 pr-4 font-medium">{a.table.email}</th>
                      <th className="py-2.5 pr-4 font-medium">{a.table.language}</th>
                      <th className="py-2.5 pr-4 font-medium">{a.table.status}</th>
                      <th className="py-2.5 text-right font-medium">{a.table.action}</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {pagedUsers.map((u) => {
                      const isSelfAdmin = u.email.toLowerCase() === ADMIN_EMAIL.toLowerCase();
                      return (
                        <tr key={u.uid}>
                          <td className="py-3 pr-4 font-medium text-slate-900">{u.username}</td>
                          <td className="py-3 pr-4 text-slate-600 font-mono text-xs">{u.email}</td>
                          <td className="py-3 pr-4 uppercase text-xs text-slate-700">
                            {u.preferredLanguage}
                          </td>
                          <td className="py-3 pr-4 text-xs font-medium">
                            <span
                              className={
                                u.accountStatus === 'active'
                                  ? 'text-emerald-700'
                                  : 'text-red-700'
                              }
                            >
                              {u.accountStatus === 'active'
                                ? t.accountStatusActive
                                : t.accountStatusSuspended}
                            </span>
                          </td>
                          <td className="py-3 text-right">
                            {isSelfAdmin ? (
                              <span className="text-xs text-slate-400">{a.userMgmt.primaryAdmin}</span>
                            ) : (
                              <button
                                type="button"
                                disabled={togglingUid === u.uid}
                                onClick={() => setPendingToggleUser(u)}
                                className="text-xs font-medium text-sky-700 hover:underline disabled:opacity-50"
                              >
                                {u.accountStatus === 'active'
                                  ? a.userMgmt.suspend
                                  : a.userMgmt.activate}
                              </button>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-slate-100 text-xs text-slate-600">
                <span>
                  {a.pagination.showing} {(safeUsersPage - 1) * PAGE_SIZE + 1}–
                  {Math.min(safeUsersPage * PAGE_SIZE, filteredUsers.length)} {a.pagination.of}{' '}
                  {filteredUsers.length}
                </span>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    disabled={safeUsersPage <= 1}
                    onClick={() => setUsersPage((p) => Math.max(1, p - 1))}
                    className="px-2.5 py-1 border border-slate-300 rounded-md hover:bg-slate-50 disabled:opacity-40"
                  >
                    {a.pagination.previous}
                  </button>
                  <span className="tabular-nums">
                    {a.pagination.page} {safeUsersPage}/{totalUserPages}
                  </span>
                  <button
                    type="button"
                    disabled={safeUsersPage >= totalUserPages}
                    onClick={() => setUsersPage((p) => Math.min(totalUserPages, p + 1))}
                    className="px-2.5 py-1 border border-slate-300 rounded-md hover:bg-slate-50 disabled:opacity-40"
                  >
                    {a.pagination.next}
                  </button>
                </div>
              </div>
            </>
          )}
        </div>
      )}

      {tab === 'apis' && (
        <div className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <h2 className="text-sm font-semibold text-slate-900">
              {a.apiMonitorTitle}
            </h2>
            <button
              type="button"
              onClick={() => void handleProbeConnections()}
              disabled={probing}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-slate-900 text-white rounded-lg hover:bg-slate-800 disabled:opacity-50 transition-colors"
            >
              <Activity className={`w-3.5 h-3.5 ${probing ? 'animate-pulse' : ''}`} aria-hidden="true" />
              {probing ? a.testingConnections : a.testConnections}
            </button>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-sm">
              <thead>
                <tr className="border-b border-slate-200 text-xs text-slate-500">
                  <th className="py-2.5 pr-4 font-medium">{a.table.service}</th>
                  <th className="py-2.5 pr-4 font-medium">{a.table.status}</th>
                  <th className="py-2.5 pr-4 font-medium">{a.table.reason}</th>
                  <th className="py-2.5 pr-4 font-medium text-right">{a.table.requests}</th>
                  <th className="py-2.5 pr-4 font-medium text-right">{a.table.errors}</th>
                  <th className="py-2.5 pr-4 font-medium text-right">{a.table.avgLatency}</th>
                  <th className="py-2.5 font-medium">{a.table.lastStatus}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {apiServices.map((svc) => (
                  <tr key={svc.name}>
                    <td className="py-3 pr-4 font-medium text-slate-900 whitespace-nowrap">{svc.name}</td>
                    <td className="py-3 pr-4 text-xs whitespace-nowrap">
                      <span
                        className={`inline-block px-2 py-0.5 rounded border font-medium ${getStatusBadgeClass(
                          svc.status
                        )}`}
                      >
                        {t.apiStatuses[svc.status]}
                      </span>
                    </td>
                    <td className="py-3 pr-4 text-xs text-slate-600 max-w-xs break-words">
                      {svc.statusReason}
                    </td>
                    <td className="py-3 pr-4 text-right font-mono tabular-nums">
                      {svc.totalRequests ?? 0}
                    </td>
                    <td className="py-3 pr-4 text-right font-mono tabular-nums text-red-700">
                      {(svc.errorCount ?? 0) + (svc.rateLimitCount ?? 0)}
                    </td>
                    <td className="py-3 pr-4 text-right font-mono tabular-nums">
                      {svc.avgLatencyMs ?? 0} ms
                    </td>
                    <td className="py-3 text-xs text-slate-600">{svc.lastStatus}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {tab === 'logs' && (
        <div className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
          <h2 className="text-sm font-semibold text-slate-900">{a.logsTitle}</h2>
          {logs.length === 0 ? (
            <p className="text-sm text-slate-500">{a.noLogs}</p>
          ) : (
            <div className="divide-y divide-slate-100 text-xs">
              {logs.slice(0, 30).map((log) => (
                <div key={log.logId} className="py-2.5 flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2 min-w-0">
                    <span className="font-mono uppercase text-slate-500">{log.eventType}</span>
                    <span aria-hidden="true">·</span>
                    <span className="text-slate-900 break-words">{log.message}</span>
                  </div>
                  <span className="font-mono tabular-nums text-slate-500 shrink-0">
                    {new Date(log.createdAtMs).toLocaleString()}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {tab === 'settings' && (
        <div className="bg-white border border-slate-200 rounded-xl p-5 space-y-6">
          <h2 className="text-sm font-semibold text-slate-900">{a.settings.title}</h2>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            <div className="border border-slate-200 rounded-lg p-4 space-y-3">
              <div>
                <h3 className="text-xs font-semibold text-slate-900">{a.settings.languageHeading}</h3>
                <p className="text-xs text-slate-500 mt-1">{a.settings.languageDesc}</p>
              </div>
              <div className="grid grid-cols-2 gap-2.5">
                <button
                  type="button"
                  onClick={() => onChangeLanguage('km')}
                  className={`px-3 py-2 text-xs font-medium rounded-lg border transition-colors flex items-center justify-center gap-1.5 ${
                    language === 'km'
                      ? 'bg-slate-900 text-white border-slate-900'
                      : 'bg-white text-slate-800 border-slate-300 hover:bg-slate-50'
                  }`}
                >
                  <span aria-hidden="true">🇰🇭</span>
                  <span>{a.languageOptionKm}</span>
                </button>
                <button
                  type="button"
                  onClick={() => onChangeLanguage('en')}
                  className={`px-3 py-2 text-xs font-medium rounded-lg border transition-colors flex items-center justify-center gap-1.5 ${
                    language === 'en'
                      ? 'bg-slate-900 text-white border-slate-900'
                      : 'bg-white text-slate-800 border-slate-300 hover:bg-slate-50'
                  }`}
                >
                  <span aria-hidden="true">🇬🇧</span>
                  <span>{a.languageOptionEn}</span>
                </button>
              </div>
            </div>

            <div className="border border-slate-200 rounded-lg p-4 space-y-3">
              <h3 className="text-xs font-semibold text-slate-900">{a.settings.accountHeading}</h3>
              <div className="text-xs text-slate-600 space-y-1">
                <p>
                  <span className="text-slate-500">{a.administratorLabel}: </span>
                  <span className="font-mono text-slate-900">{currentUser.email}</span>
                </p>
                <p>
                  <span className="text-slate-500">{a.roleLabel}: </span>
                  <span className="font-medium text-slate-900">{a.superAdminRole}</span>
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2 pt-1">
                <button
                  type="button"
                  onClick={() => void handleProbeConnections()}
                  disabled={probing}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium border border-slate-300 rounded-lg text-slate-800 hover:bg-slate-50 disabled:opacity-50"
                >
                  <Activity className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>{probing ? a.testingConnections : a.testConnections}</span>
                </button>
                <button
                  type="button"
                  onClick={() => void onSignOut()}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-red-50 text-red-700 border border-red-200 rounded-lg hover:bg-red-100"
                >
                  <LogOut className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>{a.logoutLabel}</span>
                </button>
              </div>
            </div>
          </div>

          {apiServices.length > 0 && (
            <div className="space-y-2">
              <h3 className="text-xs font-semibold text-slate-900">{a.settings.enginesHeading}</h3>
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5 text-xs">
                {apiServices.map((svc) => (
                  <div
                    key={svc.name}
                    className="border border-slate-200 rounded-lg px-3 py-2.5 flex items-center justify-between gap-2"
                  >
                    <span className="font-medium text-slate-800">{svc.name}</span>
                    <span
                      className={`px-2 py-0.5 rounded border font-medium shrink-0 ${getStatusBadgeClass(
                        svc.status
                      )}`}
                    >
                      {t.apiStatuses[svc.status]}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {/* Confirmation Modal for User Account Status Change */}
      {pendingToggleUser && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="confirm-user-toggle-title"
          className="fixed inset-0 z-50 bg-slate-900/40 flex items-center justify-center p-4"
        >
          <div className="bg-white border border-slate-200 rounded-xl max-w-md w-full p-5 space-y-4 shadow-xl">
            <h3 id="confirm-user-toggle-title" className="text-sm font-semibold text-slate-900">
              {a.userMgmt.confirmTitle}
            </h3>
            <p className="text-xs text-slate-600 leading-relaxed">
              {pendingToggleUser.accountStatus === 'active'
                ? a.userMgmt.confirmSuspendBody
                : a.userMgmt.confirmActivateBody}
            </p>
            <p className="text-xs font-mono text-slate-800 bg-slate-50 border border-slate-200 rounded-lg px-3 py-2 break-all">
              {pendingToggleUser.username} ({pendingToggleUser.email})
            </p>
            <div className="flex items-center justify-end gap-2 pt-1">
              <button
                type="button"
                disabled={Boolean(togglingUid)}
                onClick={() => setPendingToggleUser(null)}
                className="px-3 py-1.5 text-xs font-medium border border-slate-300 rounded-lg text-slate-700 hover:bg-slate-50"
              >
                {a.userMgmt.cancelButton}
              </button>
              <button
                type="button"
                disabled={Boolean(togglingUid)}
                onClick={() => void confirmToggleUser()}
                className="px-3 py-1.5 text-xs font-medium bg-slate-900 text-white rounded-lg hover:bg-slate-800 disabled:opacity-50"
              >
                {a.userMgmt.confirmButton}
              </button>
            </div>
          </div>
        </div>
      )}
    </section>
  );
};
