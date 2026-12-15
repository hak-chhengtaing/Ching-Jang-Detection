import React, { useState } from 'react';
import {
  Check,
  Copy,
  Download,
  FileText,
  FileWarning,
  ShieldAlert,
  ShieldCheck,
  ShieldQuestion,
  Trash2,
} from 'lucide-react';
import type { Language, RiskLevel, ScanReport } from '../shared/types';
import { formatTextReport, TRANSLATIONS } from '../shared/i18n';

interface ScanReportViewProps {
  report: ScanReport | null;
  language: Language;
  loading?: boolean;
  scanningTarget?: string;
  onRequestDeleteDoc?: (scanId: string) => void;
}

function getRiskColorClass(level: RiskLevel): string {
  switch (level) {
    case 'LOW':
      return 'text-emerald-700';
    case 'POTENTIALLY_SUSPICIOUS':
      return 'text-amber-700';
    case 'MEDIUM':
      return 'text-orange-700';
    case 'HIGH':
    case 'CRITICAL':
      return 'text-red-700';
    default:
      return 'text-slate-600';
  }
}

function getRiskBarColor(level: RiskLevel): string {
  switch (level) {
    case 'LOW':
      return 'bg-emerald-600';
    case 'POTENTIALLY_SUSPICIOUS':
      return 'bg-amber-500';
    case 'MEDIUM':
      return 'bg-orange-600';
    case 'HIGH':
    case 'CRITICAL':
      return 'bg-red-600';
    default:
      return 'bg-slate-400';
  }
}

export const ScanReportView: React.FC<ScanReportViewProps> = ({
  report,
  language,
  loading = false,
  scanningTarget,
  onRequestDeleteDoc,
}) => {
  const t = TRANSLATIONS[language];
  const [copied, setCopied] = useState(false);
  const [downloading, setDownloading] = useState(false);
  const separator = language === 'km' ? '៖' : ':';

  if (loading) {
    return (
      <section
        aria-label="Scan loading"
        className="bg-white border border-slate-200 rounded-xl p-6 space-y-5"
      >
        <div className="h-5 w-48 bg-slate-200 rounded" />
        <div className="h-3 w-full bg-slate-100 rounded" />
        <div className="grid grid-cols-3 gap-4 pt-2">
          <div className="h-14 bg-slate-100 rounded" />
          <div className="h-14 bg-slate-100 rounded" />
          <div className="h-14 bg-slate-100 rounded" />
        </div>
        <div className="space-y-1">
          <p className="text-sm text-slate-600">{t.scanningLabel}</p>
          {scanningTarget && (
            <p className="text-sm font-medium text-slate-900 break-words">
              {t.scanningFileLabel}
              {separator} {scanningTarget}
            </p>
          )}
        </div>
      </section>
    );
  }

  if (!report) {
    return (
      <section
        aria-label="Empty scan report"
        className="bg-white border border-slate-200 rounded-xl p-8 flex flex-col items-center justify-center text-center min-h-[420px] space-y-3"
      >
        <ShieldCheck className="w-9 h-9 text-slate-400" aria-hidden="true" />
        <h2 className="text-lg font-semibold text-slate-900">{t.reportTitle}</h2>
        <p className="text-sm text-slate-600 max-w-md">{t.noThreatsYet}</p>
      </section>
    );
  }

  const displayTarget = report.fileInfo?.originalFilename || report.target;
  const isFileReport =
    report.scanType === 'document' ||
    report.scanType === 'image' ||
    Boolean(report.fileInfo);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(formatTextReport(report, language));
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Fallback silent ignore if clipboard permission blocked
    }
  };

  const handleDownload = async () => {
    setDownloading(true);
    const fallbackFilename =
      language === 'km'
        ? `របាយការណ៍ស្កេន - ${displayTarget}.txt`
        : `Scan-Report - ${displayTarget}.txt`;
    try {
      const res = await fetch('/api/report/download', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ report, language }),
      });
      if (!res.ok) throw new Error('Download failed');
      const blob = await res.blob();
      const disposition = res.headers.get('Content-Disposition') || '';
      const rfc5987Match = disposition.match(/filename\*=UTF-8''([^;]+)/i);
      const resolvedName = rfc5987Match
        ? decodeURIComponent(rfc5987Match[1])
        : fallbackFilename;

      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = resolvedName;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch {
      // Fallback client-side UTF-8 blob download
      const blob = new Blob([formatTextReport(report, language)], {
        type: 'text/plain;charset=utf-8',
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = fallbackFilename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } finally {
      setDownloading(false);
    }
  };

  const StatusIcon =
    report.riskLevel === 'LOW'
      ? ShieldCheck
      : report.riskLevel === 'INCONCLUSIVE'
        ? ShieldQuestion
        : ShieldAlert;

  return (
    <article
      aria-label="Security scan report"
      data-testid="scan-report-card"
      className="bg-white border border-slate-200 rounded-xl p-6 space-y-6"
    >
      {/* Report Banner Title */}
      <div className="border-b border-slate-100 pb-3">
        <p className="text-xs font-semibold text-sky-800 uppercase">
          {t.reportTitle}
        </p>
      </div>

      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="space-y-1.5 min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2 text-xs font-medium text-slate-500">
            <span>{t.scanTypeLabels[report.scanType]}</span>
            <span aria-hidden="true">·</span>
            <span className="font-mono tabular-nums">{report.scanId}</span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">
              {new Date(report.scannedAt).toLocaleString()}
            </span>
          </div>
          <h2
            data-testid="report-target-heading"
            className="text-lg font-semibold text-slate-900 break-words"
          >
            {isFileReport ? `${t.fileLabel}${separator} ` : ''}
            {displayTarget}
          </h2>
        </div>
        <div className="flex flex-wrap items-center gap-2 max-w-full sm:shrink-0">
          {onRequestDeleteDoc &&
            (report.scanType === 'document' ||
              report.scanType === 'image' ||
              report.scanType === 'qr') && (
              <button
                type="button"
                onClick={() => onRequestDeleteDoc(report.scanId)}
                disabled={report.documentDeleted}
                className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium border border-slate-200 rounded-lg text-slate-700 hover:bg-slate-50 disabled:opacity-50 transition-colors whitespace-nowrap"
              >
                <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                {report.documentDeleted ? t.docDeletedBadge : t.deleteUploadedDoc}
              </button>
            )}
          <button
            type="button"
            onClick={() => void handleDownload()}
            disabled={downloading}
            className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium border border-slate-300 bg-white text-slate-800 rounded-lg hover:bg-slate-50 disabled:opacity-50 transition-colors whitespace-nowrap"
          >
            <Download className="w-3.5 h-3.5" aria-hidden="true" />
            {t.downloadReport}
          </button>
          <button
            type="button"
            onClick={() => void handleCopy()}
            className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium bg-slate-900 text-white rounded-lg hover:bg-slate-800 transition-colors whitespace-nowrap"
          >
            {copied ? (
              <Check className="w-3.5 h-3.5" aria-hidden="true" />
            ) : (
              <Copy className="w-3.5 h-3.5" aria-hidden="true" />
            )}
            {copied ? t.copied : t.copyReport}
          </button>
        </div>
      </div>

      {/* Risk & Status Summary Strip */}
      <div className="border-t border-slate-200 pt-5 grid grid-cols-1 sm:grid-cols-3 gap-5">
        <div>
          <p className="text-xs text-slate-500">{t.detectionStatusLabel}</p>
          <p
            data-testid="report-detection-status"
            className={`mt-1 text-sm font-semibold flex items-center gap-1.5 ${getRiskColorClass(
              report.riskLevel
            )}`}
          >
            <StatusIcon className="w-4 h-4 shrink-0" aria-hidden="true" />
            <span>{t.detectionStatuses[report.detectionStatus]}</span>
          </p>
        </div>

        <div>
          <p className="text-xs text-slate-500">{t.riskScoreLabel}</p>
          <p
            data-testid="report-risk-score"
            className="mt-1 text-2xl font-semibold text-slate-900 font-mono tabular-nums"
          >
            {report.riskScore}
            <span className="text-sm font-normal text-slate-500">/100</span>
          </p>
          <div className="mt-2 h-1.5 w-full bg-slate-100 rounded-full overflow-hidden">
            <div
              className={`h-full ${getRiskBarColor(report.riskLevel)} transition-all`}
              style={{ width: `${Math.max(4, report.riskScore)}%` }}
            />
          </div>
        </div>

        <div>
          <p className="text-xs text-slate-500">{t.riskLevelLabel}</p>
          <p className={`mt-1 text-sm font-semibold ${getRiskColorClass(report.riskLevel)}`}>
            {t.riskLevels[report.riskLevel]}
          </p>
          <p className="mt-1 text-xs text-slate-500 font-mono tabular-nums">
            TI {report.scoreBreakdown.threatIntelPoints} · Tech{' '}
            {report.scoreBreakdown.technicalPoints} · Content{' '}
            {report.scoreBreakdown.contentPoints} · AI {report.scoreBreakdown.aiPoints}
          </p>
        </div>
      </div>

      {/* File Information Section (when a file was uploaded) */}
      {report.fileInfo && (
        <div
          data-testid="report-file-info"
          className="border-t border-slate-200 pt-5 space-y-2.5"
        >
          <h3 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
            <FileText className="w-4 h-4 text-sky-700" aria-hidden="true" />
            <span>{t.fileInfoLabel}</span>
          </h3>
          <div className="bg-slate-50 border border-slate-200 rounded-lg p-3.5 grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
            <div className="min-w-0">
              <span className="text-slate-500 block">{t.originalFilenameLabel}</span>
              <span className="font-semibold text-slate-900 break-words">
                {report.fileInfo.originalFilename}
              </span>
            </div>
            <div className="min-w-0">
              <span className="text-slate-500 block">{t.internalFileIdLabel}</span>
              <span className="font-mono text-slate-700 break-all">
                {report.fileInfo.internalFileId}
              </span>
            </div>
            <div>
              <span className="text-slate-500 block">{t.fileSizeLabel}</span>
              <span className="font-mono tabular-nums text-slate-800">
                {Math.max(1, Math.round(report.fileInfo.fileSizeBytes / 1024))} KB
              </span>
            </div>
            <div className="min-w-0">
              <span className="text-slate-500 block">{t.mimeTypeLabel}</span>
              <span className="font-mono text-slate-800 break-all">
                {report.fileInfo.mimeType}
              </span>
            </div>
          </div>
        </div>
      )}

      {/* Threat Intelligence Sources */}
      {report.threatIntel.length > 0 && (
        <div className="border-t border-slate-200 pt-5 space-y-2.5">
          <h3 className="text-sm font-semibold text-slate-900">{t.threatIntelLabel}</h3>
          <div className="divide-y divide-slate-100 border border-slate-200 rounded-lg">
            {report.threatIntel.map((item) => (
              <div
                key={item.source}
                className="px-3.5 py-2.5 flex flex-col sm:flex-row sm:items-center justify-between gap-1 text-xs"
              >
                <span className="font-medium text-slate-900">{item.source}</span>
                <span className="text-slate-600 flex-1 sm:px-4">{item.details}</span>
                <span
                  className={`font-mono uppercase font-medium shrink-0 ${
                    item.verdict === 'malicious'
                      ? 'text-red-700'
                      : item.verdict === 'suspicious'
                        ? 'text-amber-700'
                        : item.verdict === 'clean'
                          ? 'text-emerald-700'
                          : item.verdict === 'error' || item.verdict === 'rate_limited'
                            ? 'text-red-600'
                            : 'text-slate-500'
                  }`}
                >
                  {t.verdictLabels[item.verdict] || item.verdict.replace('_', ' ')}
                </span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Evidence & Findings */}
      <div className="border-t border-slate-200 pt-5 space-y-2.5">
        <h3 className="text-sm font-semibold text-slate-900">{t.evidenceLabel}</h3>
        {report.evidence.length === 0 ? (
          <p className="text-sm text-slate-600">
            {language === 'km'
              ? 'មិនមានសញ្ញាគំរាមកំហែងជាក់លាក់ត្រូវបានរកឃើញក្នុងការត្រួតពិនិត្យនេះទេ។'
              : 'No suspicious indicators were triggered during this inspection.'}
          </p>
        ) : (
          <ul className="space-y-2">
            {report.evidence.map((item) => (
              <li
                key={item.id}
                className="text-sm text-slate-700 flex items-start gap-2.5"
              >
                <FileWarning
                  className={`w-4 h-4 mt-0.5 shrink-0 ${
                    item.severity === 'high'
                      ? 'text-red-600'
                      : item.severity === 'medium'
                        ? 'text-amber-600'
                        : 'text-slate-400'
                  }`}
                  aria-hidden="true"
                />
                <span>
                  {language === 'km' ? item.descriptionKm : item.descriptionEn}
                  {item.weight > 0 && (
                    <span className="ml-2 text-xs text-slate-500 font-mono tabular-nums">
                      (+{item.weight})
                    </span>
                  )}
                </span>
              </li>
            ))}
          </ul>
        )}
      </div>

      {/* Extracted QR / URLs / Technical Details */}
      {(report.qrPayload ||
        (report.extractedUrls && report.extractedUrls.length > 0) ||
        report.technicalDetails) && (
        <div className="border-t border-slate-200 pt-5 space-y-2 text-xs text-slate-600">
          {report.qrPayload && (
            <p className="break-all">
              <strong className="text-slate-800">QR Payload: </strong>
              <span className="font-mono">{report.qrPayload}</span>
            </p>
          )}
          {report.extractedUrls && report.extractedUrls.length > 0 && (
            <p className="break-all">
              <strong className="text-slate-800">Extracted URLs: </strong>
              <span className="font-mono">{report.extractedUrls.join(', ')}</span>
            </p>
          )}
          {report.technicalDetails && (
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 pt-1 font-mono">
              <span>Host: {report.technicalDetails.hostname}</span>
              <span>
                HTTP Status: {report.technicalDetails.httpStatus ?? 'N/A'}
              </span>
              <span>
                IPs: {report.technicalDetails.resolvedIps.join(', ') || 'Unresolved'}
              </span>
              <span>
                SSL: {report.technicalDetails.ssl ? (report.technicalDetails.ssl.valid ? 'Valid' : 'Invalid / Untrusted') : 'N/A (HTTP)'}
              </span>
            </div>
          )}
        </div>
      )}

      {/* Score Calculation, Recommendation & Limitations */}
      <div className="border-t border-slate-200 pt-5 space-y-4 text-sm">
        <div>
          <h3 className="text-xs font-semibold text-slate-500 uppercase">
            {t.scoreMathLabel}
          </h3>
          <p className="mt-1 text-slate-700 text-xs">
            {language === 'km' ? report.scoreExplanationKm : report.scoreExplanationEn}
          </p>
        </div>

        <div className="bg-slate-50 border border-slate-200 rounded-lg p-4">
          <h3 className="text-xs font-semibold text-slate-900 uppercase">
            {t.recommendationLabel}
          </h3>
          <p className="mt-1 text-slate-800">
            {language === 'km' ? report.recommendationKm : report.recommendationEn}
          </p>
        </div>

        <div>
          <h3 className="text-xs font-semibold text-slate-500 uppercase">
            {t.limitationsLabel}
          </h3>
          <p className="mt-1 text-xs text-slate-600">
            {language === 'km' ? report.limitationsKm : report.limitationsEn}
          </p>
        </div>
      </div>
    </article>
  );
};
