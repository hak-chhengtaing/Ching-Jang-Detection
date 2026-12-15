import React, { useEffect, useRef, useState } from 'react';
import type { User } from 'firebase/auth';
import {
  ArrowLeft,
  FileText,
  Globe,
  History,
  Image as ImageIcon,
  Info,
  Languages,
  MessageSquareWarning,
  QrCode,
  Send,
  Shield,
} from 'lucide-react';
import type { Language, ScanReport, StoredScanRecord } from '../shared/types';
import { TRANSLATIONS } from '../shared/i18n';
import { validateSelectedFile } from '../shared/fileValidation';
import { DragDropFileUpload } from './DragDropFileUpload';
import { ScanReportView } from './ScanReportView';

export type BotMenuSection =
  | 'menu'
  | 'url'
  | 'document'
  | 'image'
  | 'message'
  | 'qr'
  | 'language';

interface TelegramBotWorkspaceProps {
  language: Language;
  currentUser?: User | null;
  sessionScans?: StoredScanRecord[];
  onChangeLanguage: (lang: Language) => void;
  onNavigateTab: (tab: 'bot' | 'history' | 'tips' | 'about' | 'admin') => void;
  onScanComplete: (report: ScanReport) => void;
  activeReport: ScanReport | null;
  onRequestDeleteDoc: (scanId: string) => void;
}

interface BotLogEntry {
  id: string;
  sender: 'bot' | 'user';
  text: string;
}

async function parseJsonSafe(res: Response): Promise<{ report?: ScanReport; error?: string }> {
  const raw = await res.text();
  try {
    return JSON.parse(raw) as { report?: ScanReport; error?: string };
  } catch {
    return {
      error: res.ok
        ? 'Invalid response format received from server.'
        : `Server returned HTTP ${res.status}. Please try again.`,
    };
  }
}

export const TelegramBotWorkspace: React.FC<TelegramBotWorkspaceProps> = ({
  language,
  currentUser,
  sessionScans = [],
  onChangeLanguage,
  onNavigateTab,
  onScanComplete,
  activeReport,
  onRequestDeleteDoc,
}) => {
  const t = TRANSLATIONS[language];
  const [section, setSection] = useState<BotMenuSection>('url');
  const [urlInput, setUrlInput] = useState('');
  const [messageInput, setMessageInput] = useState('');
  const [qrPayloadInput, setQrPayloadInput] = useState('');
  const [commandInput, setCommandInput] = useState('');
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [loading, setLoading] = useState(false);
  const [scanningTarget, setScanningTarget] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [chatLog, setChatLog] = useState<BotLogEntry[]>([
    {
      id: 'init-1',
      sender: 'bot',
      text: `${t.brandName} — ${t.tagline}`,
    },
  ]);

  const logContainerRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    const el = logContainerRef.current;
    if (el) {
      el.scrollTop = el.scrollHeight;
    }
  }, [chatLog]);

  const appendLog = (sender: 'bot' | 'user', text: string) => {
    setChatLog((prev) => [
      ...prev.slice(-8),
      { id: `${Date.now()}-${Math.random()}`, sender, text },
    ]);
  };

  const handleSlashCommand = (rawCmd: string) => {
    const trimmed = rawCmd.trim();
    if (!trimmed) return;
    const cmd = trimmed.split(/\s+/)[0].split('@')[0].toLowerCase();
    appendLog('user', rawCmd);
    setCommandInput('');
    setErrorMsg(null);

    if (cmd === '/start' || cmd === '/help' || cmd === '/scan' || cmd === '/settings') {
      setSection('menu');
      appendLog('bot', t.commandsHint);
    } else if (cmd === '/history') {
      onNavigateTab('history');
    } else if (cmd === '/report') {
      const total = sessionScans.length;
      const dangerous = sessionScans.filter(
        (s) => s.detectionStatus === 'CONFIRMED_MALICIOUS' || s.riskScore >= 61
      ).length;
      const suspicious = sessionScans.filter(
        (s) =>
          s.detectionStatus !== 'CONFIRMED_MALICIOUS' &&
          s.riskScore < 61 &&
          (s.detectionStatus === 'SUSPICIOUS' || s.riskScore >= 21)
      ).length;
      const highest = sessionScans.reduce((max, s) => Math.max(max, s.riskScore), 0);
      const summary =
        language === 'km'
          ? `🛡️ របាយការណ៍សុវត្ថិភាព\n• ការពិនិត្យសរុប៖ ${total}\n• 🔴 គ្រោះថ្នាក់៖ ${dangerous} | 🟠 សង្ស័យ៖ ${suspicious}\n• 🔺 ពិន្ទុខ្ពស់បំផុត៖ ${highest}/100`
          : `🛡️ Security Summary Report\n• Total Scans: ${total}\n• 🔴 Dangerous: ${dangerous} | 🟠 Suspicious: ${suspicious}\n• 🔺 Highest Risk Score: ${highest}/100`;
      appendLog('bot', summary);
    } else if (cmd === '/language') {
      setSection('language');
    } else if (cmd === '/about') {
      onNavigateTab('about');
    } else if (/^https?:\/\//i.test(trimmed)) {
      setSection('url');
      setUrlInput(trimmed);
      void runUrlScan(trimmed);
    } else {
      appendLog(
        'bot',
        language === 'km'
          ? 'ពាក្យបញ្ជាមិនស្គាល់។ សូមប្រើ /start /help /scan /history /report /settings /language /about'
          : 'Unknown command. Try /start, /help, /scan, /history, /report, /settings, /language, or /about.'
      );
    }
  };

  const getOptionalAuthHeaders = async (): Promise<Record<string, string>> => {
    if (!currentUser) return {};
    try {
      const token = await currentUser.getIdToken();
      return token ? { Authorization: `Bearer ${token}` } : {};
    } catch {
      return {};
    }
  };

  const runUrlScan = async (targetUrl: string) => {
    const clean = targetUrl.trim();
    if (!clean) {
      setErrorMsg(
        language === 'km' ? 'សូមបញ្ចូល URL ជាមុនសិន។' : 'Please enter a URL to scan.'
      );
      return;
    }
    setLoading(true);
    setScanningTarget(clean);
    setErrorMsg(null);
    appendLog('user', `🔍 ${clean}`);
    try {
      const authHeaders = await getOptionalAuthHeaders();
      const res = await fetch('/api/scan/url', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...authHeaders },
        body: JSON.stringify({ url: clean }),
      });
      const data = await parseJsonSafe(res);
      if (!res.ok || !data.report) {
        throw new Error(data.error || 'URL scan failed.');
      }
      onScanComplete(data.report);
      appendLog(
        'bot',
        `${t.riskScoreLabel}: ${data.report.riskScore}/100 · ${t.riskLevels[data.report.riskLevel]}`
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Scan failed.';
      setErrorMsg(msg);
      appendLog('bot', msg);
    } finally {
      setLoading(false);
      setScanningTarget(null);
    }
  };

  const runMessageScan = async () => {
    const clean = messageInput.trim();
    if (!clean) {
      setErrorMsg(
        language === 'km'
          ? 'សូមបញ្ចូលអត្ថបទសារគួរឱ្យសង្ស័យ។'
          : 'Please paste a suspicious message to scan.'
      );
      return;
    }
    setLoading(true);
    setScanningTarget(clean.slice(0, 60));
    setErrorMsg(null);
    appendLog('user', `💬 ${clean.slice(0, 90)}${clean.length > 90 ? '...' : ''}`);
    try {
      const authHeaders = await getOptionalAuthHeaders();
      const res = await fetch('/api/scan/message', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...authHeaders },
        body: JSON.stringify({ text: clean }),
      });
      const data = await parseJsonSafe(res);
      if (!res.ok || !data.report) {
        throw new Error(data.error || 'Message scan failed.');
      }
      onScanComplete(data.report);
      appendLog(
        'bot',
        `${t.riskScoreLabel}: ${data.report.riskScore}/100 · ${t.riskLevels[data.report.riskLevel]}`
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Scan failed.';
      setErrorMsg(msg);
      appendLog('bot', msg);
    } finally {
      setLoading(false);
      setScanningTarget(null);
    }
  };

  const runFileOrQrScan = async (mode: 'document' | 'image' | 'qr') => {
    if (!selectedFile && !(mode === 'qr' && qrPayloadInput.trim())) {
      setErrorMsg(
        language === 'km'
          ? 'សូមជ្រើសរើសឯកសារ ឬបញ្ចូលទិន្នន័យកូដ QR។'
          : 'សូមជ្រើសរើសឯកសារជាមុនសិន។ (Please select a file or enter a QR payload to scan.)'
      );
      return;
    }
    if (selectedFile) {
      const validation = validateSelectedFile(selectedFile, mode, language);
      if (!validation.valid) {
        setErrorMsg(validation.errorMessage || 'ប្រភេទឯកសារ ឬទំហំឯកសារមិនត្រឹមត្រូវទេ។');
        return;
      }
    }
    setLoading(true);
    setScanningTarget(selectedFile ? selectedFile.name : qrPayloadInput.trim());
    setErrorMsg(null);
    appendLog(
      'user',
      selectedFile ? `📎 ${selectedFile.name}` : `📱 ${qrPayloadInput.slice(0, 60)}`
    );
    try {
      const authHeaders = await getOptionalAuthHeaders();
      const form = new FormData();
      form.append('mode', mode);
      if (selectedFile) {
        form.append('originalFilename', selectedFile.name);
        form.append('file', selectedFile, selectedFile.name);
      }
      if (mode === 'qr' && qrPayloadInput.trim()) {
        form.append('qrPayload', qrPayloadInput.trim());
      }
      const res = await fetch('/api/scan/file', {
        method: 'POST',
        headers: authHeaders,
        body: form,
      });
      const data = await parseJsonSafe(res);
      if (!res.ok || !data.report) {
        throw new Error(data.error || 'File scan failed.');
      }
      onScanComplete(data.report);
      appendLog(
        'bot',
        `${t.riskScoreLabel}: ${data.report.riskScore}/100 · ${t.riskLevels[data.report.riskLevel]}`
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Scan failed.';
      setErrorMsg(msg);
      appendLog('bot', msg);
    } finally {
      setLoading(false);
      setScanningTarget(null);
    }
  };

  const menuActions = [
    { id: 'url', label: t.menuItems.url, icon: Globe, onClick: () => setSection('url') },
    { id: 'document', label: t.menuItems.document, icon: FileText, onClick: () => { setSection('document'); setSelectedFile(null); } },
    { id: 'image', label: t.menuItems.image, icon: ImageIcon, onClick: () => { setSection('image'); setSelectedFile(null); } },
    { id: 'message', label: t.menuItems.message, icon: MessageSquareWarning, onClick: () => setSection('message') },
    { id: 'qr', label: t.menuItems.qr, icon: QrCode, onClick: () => { setSection('qr'); setSelectedFile(null); } },
    { id: 'history', label: t.menuItems.history, icon: History, onClick: () => onNavigateTab('history') },
    { id: 'tips', label: t.menuItems.tips, icon: Shield, onClick: () => onNavigateTab('tips') },
    { id: 'language', label: t.menuItems.language, icon: Languages, onClick: () => setSection('language') },
    { id: 'about', label: t.menuItems.about, icon: Info, onClick: () => onNavigateTab('about') },
  ] as const;

  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
      {/* Left Column: Telegram Bot Interactive Interface */}
      <section
        aria-label="Telegram Bot interface"
        className="lg:col-span-5 bg-white border border-slate-200 rounded-xl overflow-hidden"
      >
        {/* Bot Identity Header */}
        <div className="px-5 py-4 bg-slate-900 text-white flex items-center justify-between gap-3">
          <div>
            <h1 className="text-base font-semibold tracking-tight">{t.brandName}</h1>
            <p className="text-xs text-slate-300 mt-0.5">{t.tagline}</p>
          </div>
          {section !== 'menu' && (
            <button
              type="button"
              onClick={() => {
                setSection('menu');
                setErrorMsg(null);
              }}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-slate-800 hover:bg-slate-700 text-white rounded-lg transition-colors whitespace-nowrap shrink-0"
            >
              <ArrowLeft className="w-3.5 h-3.5" aria-hidden="true" />
              {t.backToMainMenu}
            </button>
          )}
        </div>

        {/* Live Bot Message Stream */}
        <div
          ref={logContainerRef}
          className="px-5 py-3 bg-slate-50 border-b border-slate-200 max-h-48 overflow-y-auto space-y-2"
        >
          <div className="text-xs px-3 py-2 rounded-lg max-w-[90%] bg-white border border-slate-200 text-slate-700">
            {t.brandName} — {t.tagline}
          </div>
          {chatLog.slice(1).map((entry) => (
            <div
              key={entry.id}
              className={`text-xs px-3 py-2 rounded-lg max-w-[90%] whitespace-pre-line break-words ${
                entry.sender === 'user'
                  ? 'ml-auto bg-sky-700 text-white'
                  : 'bg-white border border-slate-200 text-slate-700'
              }`}
            >
              {entry.text}
            </div>
          ))}
        </div>

        {/* Interactive Main Menu or Active Scanner Panel */}
        <div className="p-5 space-y-5">
          {section === 'menu' && (
            <div className="space-y-3">
              <h2 className="text-sm font-semibold text-slate-900">{t.menuTitle}</h2>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                {menuActions.map((item) => {
                  const Icon = item.icon;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => {
                        setErrorMsg(null);
                        item.onClick();
                      }}
                      className="flex items-center gap-2.5 px-3.5 py-2.5 text-left text-sm font-medium text-slate-800 bg-slate-50 hover:bg-slate-100 border border-slate-200 rounded-lg transition-colors"
                    >
                      <Icon className="w-4 h-4 text-sky-700 shrink-0" aria-hidden="true" />
                      <span className="truncate">{item.label}</span>
                    </button>
                  );
                })}
              </div>
            </div>
          )}

          {section !== 'menu' && (
            <div className="flex flex-wrap gap-2 pb-3 border-b border-slate-100">
              {(['url', 'document', 'image', 'message', 'qr', 'language'] as const).map(
                (tabId) => (
                  <button
                    key={tabId}
                    type="button"
                    onClick={() => {
                      setSection(tabId);
                      setErrorMsg(null);
                      setSelectedFile(null);
                    }}
                    className={`px-3 py-2 text-xs font-medium rounded-lg transition-colors whitespace-nowrap ${
                      section === tabId
                        ? 'bg-slate-900 text-white'
                        : 'bg-slate-100 text-slate-700 hover:bg-slate-200'
                    }`}
                  >
                    {tabId === 'language' ? t.menuItems.language : t.menuItems[tabId]}
                  </button>
                )
              )}
            </div>
          )}

          {section === 'url' && (
            <form
              onSubmit={(e) => {
                e.preventDefault();
                void runUrlScan(urlInput);
              }}
              className="space-y-3"
            >
              <label htmlFor="url-scan-input" className="block text-sm font-medium text-slate-900">
                {t.menuItems.url}
              </label>
              <input
                id="url-scan-input"
                type="text"
                value={urlInput}
                onChange={(e) => setUrlInput(e.target.value)}
                placeholder={t.urlPlaceholder}
                className="w-full px-3.5 py-2.5 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-sky-600"
              />
              <div className="flex flex-wrap items-center justify-between gap-2">
                <button
                  type="button"
                  onClick={() => setUrlInput('http://paypa1-secure-verify.tk/login?otp=1')}
                  className="text-xs text-sky-700 hover:underline"
                >
                  {language === 'km' ? 'សាកល្បងតំណភ្ជាប់ Phishing គំរូ' : 'Load sample suspicious URL'}
                </button>
                <button
                  type="submit"
                  disabled={loading}
                  className="px-4 py-2 text-sm font-medium bg-sky-700 text-white rounded-lg hover:bg-sky-800 disabled:opacity-50 transition-colors"
                >
                  {loading ? '...' : t.scanNow}
                </button>
              </div>
            </form>
          )}

          {section === 'message' && (
            <form
              onSubmit={(e) => {
                e.preventDefault();
                void runMessageScan();
              }}
              className="space-y-3"
            >
              <label htmlFor="msg-scan-input" className="block text-sm font-medium text-slate-900">
                {t.menuItems.message}
              </label>
              <textarea
                id="msg-scan-input"
                rows={4}
                value={messageInput}
                onChange={(e) => setMessageInput(e.target.value)}
                placeholder={t.messagePlaceholder}
                className="w-full px-3.5 py-2.5 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-sky-600"
              />
              <div className="flex flex-wrap items-center justify-between gap-2">
                <button
                  type="button"
                  onClick={() =>
                    setMessageInput(
                      'URGENT: Your ABA Bank account has been suspended. Verify your OTP code immediately at http://aba-verify-kh.tk to avoid permanent lock.'
                    )
                  }
                  className="text-xs text-sky-700 hover:underline"
                >
                  {language === 'km' ? 'សាកល្បងសារបោកប្រាស់គំរូ' : 'Load sample scam message'}
                </button>
                <button
                  type="submit"
                  disabled={loading}
                  className="px-4 py-2 text-sm font-medium bg-sky-700 text-white rounded-lg hover:bg-sky-800 disabled:opacity-50 transition-colors"
                >
                  {loading ? '...' : t.scanNow}
                </button>
              </div>
            </form>
          )}

          {(section === 'document' || section === 'image' || section === 'qr') && (
            <form
              onSubmit={(e) => {
                e.preventDefault();
                void runFileOrQrScan(section);
              }}
              className="space-y-3"
            >
              <label htmlFor="file-upload-input" className="block text-sm font-medium text-slate-900">
                {t.menuItems[section]}
              </label>
              <DragDropFileUpload
                mode={section}
                language={language}
                selectedFile={selectedFile}
                disabled={loading}
                onFileChange={setSelectedFile}
                onValidationError={setErrorMsg}
              />

              {loading && scanningTarget && (
                <p
                  data-testid="scan-processing-status"
                  className="text-xs text-sky-800 bg-sky-50 border border-sky-200 rounded-lg px-3 py-2 break-words"
                >
                  {t.scanningFileLabel}: <strong>{scanningTarget}</strong>
                </p>
              )}

              {section === 'qr' && (
                <div className="space-y-1.5">
                  <label htmlFor="qr-payload-input" className="block text-xs font-medium text-slate-700">
                    {t.qrPayloadPlaceholder}
                  </label>
                  <input
                    id="qr-payload-input"
                    type="text"
                    value={qrPayloadInput}
                    onChange={(e) => setQrPayloadInput(e.target.value)}
                    placeholder="https://example-pay.tk/khqr"
                    className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-sky-600"
                  />
                </div>
              )}

              <div className="flex justify-end">
                <button
                  type="submit"
                  disabled={loading}
                  className="px-4 py-2 text-sm font-medium bg-sky-700 text-white rounded-lg hover:bg-sky-800 disabled:opacity-50 transition-colors"
                >
                  {loading ? '...' : t.scanNow}
                </button>
              </div>
            </form>
          )}

          {section === 'language' && (
            <div className="space-y-3">
              <h2 className="text-sm font-semibold text-slate-900">{t.menuItems.language}</h2>
              <div className="grid grid-cols-2 gap-3">
                <button
                  type="button"
                  onClick={() => {
                    onChangeLanguage('en');
                    appendLog('bot', TRANSLATIONS.en.languageUpdated);
                    setSection('menu');
                  }}
                  className={`px-4 py-3 text-sm font-medium rounded-lg border transition-colors ${
                    language === 'en'
                      ? 'bg-slate-900 text-white border-slate-900'
                      : 'bg-white text-slate-800 border-slate-300 hover:bg-slate-50'
                  }`}
                >
                  EN · {t.chooseEn}
                </button>
                <button
                  type="button"
                  onClick={() => {
                    onChangeLanguage('km');
                    appendLog('bot', TRANSLATIONS.km.languageUpdated);
                    setSection('menu');
                  }}
                  className={`px-4 py-3 text-sm font-medium rounded-lg border transition-colors ${
                    language === 'km'
                      ? 'bg-slate-900 text-white border-slate-900'
                      : 'bg-white text-slate-800 border-slate-300 hover:bg-slate-50'
                  }`}
                >
                  KH · {t.chooseKm}
                </button>
              </div>
            </div>
          )}

          {errorMsg && (
            <p role="alert" className="text-xs text-red-700 bg-red-50 border border-red-200 rounded-lg p-3">
              {errorMsg}
            </p>
          )}

          {/* Telegram Slash Command Bar */}
          <form
            onSubmit={(e) => {
              e.preventDefault();
              handleSlashCommand(commandInput);
            }}
            className="pt-3 border-t border-slate-200 space-y-2"
          >
            <p className="text-xs text-slate-500">{t.commandsHint}</p>
            <div className="flex gap-2">
              <label htmlFor="bot-command-input" className="sr-only">
                Telegram Bot Command
              </label>
              <input
                id="bot-command-input"
                type="text"
                value={commandInput}
                onChange={(e) => setCommandInput(e.target.value)}
                placeholder="/start, /help, /scan, /history, /language..."
                className="flex-1 px-3 py-2 text-xs font-mono border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-sky-600"
              />
              <button
                type="submit"
                aria-label="Send command"
                className="px-3 py-2 bg-slate-900 text-white rounded-lg hover:bg-slate-800 transition-colors"
              >
                <Send className="w-4 h-4" aria-hidden="true" />
              </button>
            </div>
          </form>
        </div>
      </section>

      {/* Right Column: Live Professional Scan Report */}
      <div className="lg:col-span-7">
        <ScanReportView
          report={activeReport}
          language={language}
          loading={loading}
          scanningTarget={scanningTarget ?? undefined}
          onRequestDeleteDoc={onRequestDeleteDoc}
        />
      </div>
    </div>
  );
};
