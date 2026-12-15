import React, { useMemo, useState } from 'react';
import { Eye, Lock, Search, Trash2 } from 'lucide-react';
import type { Language, RiskLevel, StoredScanRecord } from '../shared/types';
import { TRANSLATIONS } from '../shared/i18n';
import { AuthFormCard } from './AuthFormCard';

interface ScanHistoryViewProps {
  language: Language;
  scans: StoredScanRecord[];
  isSignedIn: boolean;
  isSuspended?: boolean;
  loading?: boolean;
  signingIn?: boolean;
  authError?: string | null;
  onSelectScan: (scan: StoredScanRecord) => void;
  onDeleteScan: (scanId: string) => void;
  onClearAll: () => void;
  onMarkDocDeleted: (scanId: string) => void;
  onLogin: (email: string, password: string) => Promise<void>;
  onRegister: (name: string, email: string, password: string) => Promise<void>;
}

export const ScanHistoryView: React.FC<ScanHistoryViewProps> = ({
  language,
  scans,
  isSignedIn,
  isSuspended = false,
  loading = false,
  signingIn = false,
  authError = null,
  onSelectScan,
  onDeleteScan,
  onClearAll,
  onMarkDocDeleted,
  onLogin,
  onRegister,
}) => {
  const t = TRANSLATIONS[language];
  const [queryText, setQueryText] = useState('');
  const [riskFilter, setRiskFilter] = useState<'ALL' | RiskLevel>('ALL');

  const filtered = useMemo(() => {
    const q = queryText.trim().toLowerCase();
    return scans.filter((s) => {
      if (riskFilter !== 'ALL' && s.riskLevel !== riskFilter) return false;
      if (!q) return true;
      return (
        s.targetSummary.toLowerCase().includes(q) ||
        s.scanId.toLowerCase().includes(q) ||
        s.detectionStatus.toLowerCase().includes(q)
      );
    });
  }, [scans, queryText, riskFilter]);

  if (!isSignedIn) {
    return (
      <section
        aria-label="Scan history authentication required"
        data-testid="history-auth-gate"
        className="bg-white border border-slate-200 rounded-xl p-8 max-w-xl mx-auto text-center space-y-5"
      >
        <Lock className="w-8 h-8 text-slate-500 mx-auto" aria-hidden="true" />
        <div className="space-y-2">
          <h1 className="text-xl font-semibold text-slate-900">{t.menuItems.history}</h1>
          <p className="text-sm text-slate-600">{t.signInToSync}</p>
        </div>
        <AuthFormCard
          language={language}
          initialMode="login"
          loading={signingIn}
          errorMessage={authError}
          onLogin={onLogin}
          onRegister={onRegister}
        />
      </section>
    );
  }

  return (
    <section aria-label="Scan history" className="bg-white border border-slate-200 rounded-xl p-6 space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold text-slate-900">{t.menuItems.history}</h1>
          {loading && (
            <p className="text-xs text-slate-500 mt-1">
              {language === 'km' ? 'កំពុងផ្ទុកប្រវត្តិស្កេនពី Firestore...' : 'Loading scan history from Firestore...'}
            </p>
          )}
        </div>
        {scans.length > 0 && !isSuspended && (
          <button
            type="button"
            onClick={onClearAll}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-red-700 border border-red-200 rounded-lg hover:bg-red-50 transition-colors"
          >
            <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
            {t.clearHistory}
          </button>
        )}
      </div>

      {/* Search & Risk Filter Toolbar */}
      <div className="flex flex-col sm:flex-row gap-3">
        <div className="relative flex-1">
          <Search
            className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2"
            aria-hidden="true"
          />
          <label htmlFor="history-search" className="sr-only">
            {t.searchHistoryPlaceholder}
          </label>
          <input
            id="history-search"
            type="text"
            value={queryText}
            onChange={(e) => setQueryText(e.target.value)}
            placeholder={t.searchHistoryPlaceholder}
            className="w-full pl-9 pr-3 py-2 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-sky-600"
          />
        </div>
        <label htmlFor="history-risk-filter" className="sr-only">
          {t.admin.allRiskLevels}
        </label>
        <select
          id="history-risk-filter"
          value={riskFilter}
          onChange={(e) => setRiskFilter(e.target.value as 'ALL' | RiskLevel)}
          className="px-3 py-2 text-sm border border-slate-300 rounded-lg bg-white text-slate-800 focus:outline-none focus:ring-2 focus:ring-sky-600"
        >
          <option value="ALL">{t.admin.allRiskLevels}</option>
          <option value="LOW">{t.riskLevels.LOW}</option>
          <option value="POTENTIALLY_SUSPICIOUS">{t.riskLevels.POTENTIALLY_SUSPICIOUS}</option>
          <option value="MEDIUM">{t.riskLevels.MEDIUM}</option>
          <option value="HIGH">{t.riskLevels.HIGH}</option>
          <option value="CRITICAL">{t.riskLevels.CRITICAL}</option>
          <option value="INCONCLUSIVE">{t.riskLevels.INCONCLUSIVE}</option>
        </select>
      </div>

      {/* Data Table (md+) & Mobile Stacked Cards (<md) */}
      {filtered.length === 0 ? (
        <div className="py-12 text-center border-t border-slate-200">
          <p className="text-sm text-slate-600">{t.noThreatsYet}</p>
        </div>
      ) : (
        <>
          <div className="md:hidden space-y-3 border-t border-slate-200 pt-4">
            {filtered.map((item) => (
              <article
                key={item.scanId}
                className="border border-slate-200 rounded-lg p-4 space-y-2.5 bg-slate-50/50"
              >
                <div className="flex items-center justify-between gap-2 text-xs">
                  <span className="font-mono text-slate-600">{item.scanId}</span>
                  <span className="font-mono tabular-nums font-semibold text-slate-900">
                    {item.riskScore}/100
                  </span>
                </div>
                <div className="text-sm font-medium text-slate-900 break-words leading-relaxed">
                  <span className="text-xs text-slate-500 mr-1.5">
                    {t.scanTypeLabels[item.scanType]} ·
                  </span>
                  {item.targetSummary}
                </div>
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <span
                    className={`font-medium ${
                      item.riskScore >= 61
                        ? 'text-red-700'
                        : item.riskScore >= 21
                          ? 'text-amber-700'
                          : 'text-emerald-700'
                    }`}
                  >
                    {t.detectionStatuses[item.detectionStatus]}
                  </span>
                  <span className="text-slate-500 tabular-nums">
                    {new Date(item.createdAtMs).toLocaleString()}
                  </span>
                </div>
                <div className="flex flex-wrap items-center gap-4 pt-2 border-t border-slate-200">
                  <button
                    type="button"
                    onClick={() => onSelectScan(item)}
                    aria-label={`${t.viewReport} ${item.scanId}`}
                    className="inline-flex items-center gap-1.5 text-xs font-medium text-sky-700 hover:underline py-1"
                  >
                    <Eye className="w-3.5 h-3.5" aria-hidden="true" />
                    {t.viewReport}
                  </button>
                  {!isSuspended &&
                    (item.scanType === 'document' ||
                      item.scanType === 'image' ||
                      item.scanType === 'qr') &&
                    !item.documentDeleted && (
                      <button
                        type="button"
                        onClick={() => onMarkDocDeleted(item.scanId)}
                        className="text-xs text-slate-600 hover:underline py-1"
                      >
                        {t.deleteUploadedDoc}
                      </button>
                    )}
                  {!isSuspended && (
                    <button
                      type="button"
                      onClick={() => onDeleteScan(item.scanId)}
                      aria-label={`${t.deleteScan} ${item.scanId}`}
                      className="text-xs font-medium text-red-700 hover:underline py-1"
                    >
                      {t.deleteScan}
                    </button>
                  )}
                </div>
              </article>
            ))}
          </div>

          <div className="hidden md:block overflow-x-auto border-t border-slate-200">
            <table className="w-full text-left border-collapse text-sm">
              <thead>
                <tr className="border-b border-slate-200 text-xs text-slate-500">
                  <th className="py-3 pr-4 font-medium">{t.scanIdLabel}</th>
                  <th className="py-3 pr-4 font-medium">{t.targetLabel}</th>
                  <th className="py-3 pr-4 font-medium">{t.detectionStatusLabel}</th>
                  <th className="py-3 pr-4 font-medium text-right">{t.riskScoreLabel}</th>
                  <th className="py-3 pr-4 font-medium">{t.scanDateLabel}</th>
                  <th className="py-3 text-right font-medium">{t.actionsLabel}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {filtered.map((item) => (
                  <tr key={item.scanId} className="hover:bg-slate-50 transition-colors">
                    <td className="py-3 pr-4 font-mono text-xs text-slate-600 whitespace-nowrap">
                      {item.scanId}
                    </td>
                    <td
                      title={item.targetSummary}
                      className="py-3 pr-4 min-w-[180px] max-w-sm break-words text-slate-900 font-medium"
                    >
                      <span className="text-xs text-slate-500 mr-1.5">
                        {t.scanTypeLabels[item.scanType]} ·
                      </span>
                      {item.targetSummary}
                    </td>
                    <td className="py-3 pr-4 text-xs font-medium whitespace-nowrap">
                      <span
                        className={
                          item.riskScore >= 61
                            ? 'text-red-700'
                            : item.riskScore >= 21
                              ? 'text-amber-700'
                              : 'text-emerald-700'
                        }
                      >
                        {t.detectionStatuses[item.detectionStatus]}
                      </span>
                    </td>
                    <td className="py-3 pr-4 text-right font-mono tabular-nums font-semibold text-slate-900">
                      {item.riskScore}/100
                    </td>
                    <td className="py-3 pr-4 text-xs text-slate-500 tabular-nums whitespace-nowrap">
                      {new Date(item.createdAtMs).toLocaleString()}
                    </td>
                    <td className="py-3 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-3">
                        <button
                          type="button"
                          onClick={() => onSelectScan(item)}
                          aria-label={`${t.viewReport} ${item.scanId}`}
                          className="inline-flex items-center gap-1 text-xs font-medium text-sky-700 hover:underline"
                        >
                          <Eye className="w-3.5 h-3.5" aria-hidden="true" />
                          {t.viewReport}
                        </button>
                        {!isSuspended &&
                          (item.scanType === 'document' ||
                            item.scanType === 'image' ||
                            item.scanType === 'qr') &&
                          !item.documentDeleted && (
                            <button
                              type="button"
                              onClick={() => onMarkDocDeleted(item.scanId)}
                              className="text-xs text-slate-600 hover:underline"
                            >
                              {t.deleteUploadedDoc}
                            </button>
                          )}
                        {!isSuspended && (
                          <button
                            type="button"
                            onClick={() => onDeleteScan(item.scanId)}
                            aria-label={`${t.deleteScan} ${item.scanId}`}
                            className="text-xs font-medium text-red-700 hover:underline"
                          >
                            {t.deleteScan}
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </section>
  );
};
