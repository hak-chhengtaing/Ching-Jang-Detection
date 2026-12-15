import type { Language } from '../src/shared/types';
import { TRANSLATIONS } from '../src/shared/i18n';
import {
  scanMessageTarget,
  scanUploadedFileTarget,
  scanUrlTarget,
} from './scannerOrchestrator';
import { getApiTelemetrySnapshot, recordApiMetric } from './threatIntelService';
import { sanitizePreservedFilename } from '../src/shared/filenameUtils';
import { telegramDb, TelegramBotDatabase } from './telegramStore';
import {
  escapeTelegramHtml,
  formatAboutTelegramHtml,
  formatErrorTelegramHtml,
  formatHelpTelegramHtml,
  formatHistoryTelegramHtml,
  formatLanguagePromptTelegramHtml,
  formatMainMenuTelegramHtml,
  formatMonthlyReportTelegramHtml,
  formatScanPromptTelegramHtml,
  formatScanReportTelegramHtml,
  formatScanningProgressTelegramHtml,
  formatSettingsTelegramHtml,
  formatStartWelcomeTelegramHtml,
  formatTipsTelegramHtml,
} from './telegramFormatter';

export type TelegramSender = (
  method: string,
  body: Record<string, unknown>
) => Promise<Record<string, unknown> | null>;

export interface TelegramUpdateOptions {
  sender?: TelegramSender;
  db?: TelegramBotDatabase;
  downloadFile?: (filePath: string) => Promise<Buffer>;
}

interface BotSessionState {
  awaitingMode: 'url' | 'document' | 'image' | 'message' | 'qr' | null;
}

const chatSessions = new Map<number, BotSessionState>();

function getSession(chatId: number): BotSessionState {
  let session = chatSessions.get(chatId);
  if (!session) {
    session = { awaitingMode: null };
    chatSessions.set(chatId, session);
  }
  return session;
}

function extractTelegramUsername(
  from?: { username?: string; first_name?: string; last_name?: string },
  fallbackChatId?: number
): string {
  if (from?.username?.trim()) {
    return `@${from.username.trim()}`;
  }
  const fullName = [from?.first_name, from?.last_name]
    .map((p) => p?.trim())
    .filter(Boolean)
    .join(' ');
  if (fullName) return fullName;
  return fallbackChatId ? `User_${fallbackChatId}` : 'Komnot User';
}

function normalizeSlashCommand(rawText: string): string {
  const firstToken = rawText.trim().split(/\s+/)[0] || '';
  if (!firstToken.startsWith('/')) return '';
  return firstToken.split('@')[0].toLowerCase();
}

function stripHtmlTagsForFallback(html: string): string {
  return html
    .replace(/<br\s*\/?>/gi, '\n')
    .replace(/<\/?(?:b|i|code|pre|blockquote)>/gi, '')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&amp;/g, '&');
}

function mainMenuKeyboard(lang: Language) {
  const m = TRANSLATIONS[lang].menuItems;
  const reportLabel = lang === 'km' ? 'របាយការណ៍ប្រចាំខែ (/report)' : 'Monthly Report (/report)';
  const settingsLabel = lang === 'km' ? 'ការកំណត់ (/settings)' : 'Settings (/settings)';
  return {
    inline_keyboard: [
      [{ text: `🔗 ${m.url}`, callback_data: 'menu:url' }],
      [
        { text: `📎 ${m.document}`, callback_data: 'menu:document' },
        { text: `🖼️ ${m.image}`, callback_data: 'menu:image' },
      ],
      [
        { text: `💬 ${m.message}`, callback_data: 'menu:message' },
        { text: `📱 ${m.qr}`, callback_data: 'menu:qr' },
      ],
      [
        { text: `📊 ${m.history}`, callback_data: 'menu:history' },
        { text: `🛡️ ${reportLabel}`, callback_data: 'menu:report' },
      ],
      [
        { text: `💡 ${m.tips}`, callback_data: 'menu:tips' },
        { text: `⚙️ ${settingsLabel}`, callback_data: 'menu:settings' },
      ],
      [
        { text: `🌐 ${m.language}`, callback_data: 'menu:language' },
        { text: `ℹ️ ${m.about}`, callback_data: 'menu:about' },
      ],
    ],
  };
}

function backMenuKeyboard(lang: Language, includeReportButton = false) {
  const rows: Array<Array<{ text: string; callback_data: string }>> = [];
  if (includeReportButton) {
    rows.push([
      {
        text: lang === 'km' ? '🛡️ របាយការណ៍ប្រចាំខែ (/report)' : '🛡️ Monthly Report (/report)',
        callback_data: 'menu:report',
      },
    ]);
  }
  rows.push([{ text: `⬅️ ${TRANSLATIONS[lang].backToMainMenu}`, callback_data: 'menu:home' }]);
  return { inline_keyboard: rows };
}

function languageKeyboard(lang: Language, includeBack = true) {
  const rows: Array<Array<{ text: string; callback_data: string }>> = [
    [
      { text: '🇰🇭 ភាសាខ្មែរ (Khmer)', callback_data: 'lang:km' },
      { text: '🇬🇧 English', callback_data: 'lang:en' },
    ],
  ];
  if (includeBack) {
    rows.push([{ text: `⬅️ ${TRANSLATIONS[lang].backToMainMenu}`, callback_data: 'menu:home' }]);
  }
  return { inline_keyboard: rows };
}

async function defaultTgCall(
  method: string,
  body: Record<string, unknown>
): Promise<Record<string, unknown> | null> {
  const token = process.env.TELEGRAM_BOT_TOKEN?.trim();
  if (!token) return null;
  const start = Date.now();
  try {
    const res = await fetch(`https://api.telegram.org/bot${token}/${method}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    const json = (await res.json()) as Record<string, unknown>;
    recordApiMetric('TelegramBot', res.ok ? 'success' : 'error', Date.now() - start, `HTTP ${res.status}`);

    // Fallback: if Telegram rejects HTML entities for any edge case, retry once as plain text
    if (!res.ok && method === 'sendMessage' && body.parse_mode && typeof body.text === 'string') {
      const plainBody: Record<string, unknown> = { ...body, text: stripHtmlTagsForFallback(body.text) };
      delete plainBody.parse_mode;
      const retryRes = await fetch(`https://api.telegram.org/bot${token}/${method}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(plainBody),
      });
      return (await retryRes.json()) as Record<string, unknown>;
    }
    return json;
  } catch (err) {
    recordApiMetric(
      'TelegramBot',
      'error',
      Date.now() - start,
      err instanceof Error ? err.message : 'Network error'
    );
    return null;
  }
}

async function sendHtmlMessage(
  tgCall: TelegramSender,
  chatId: number,
  htmlText: string,
  replyMarkup?: Record<string, unknown>
) {
  await tgCall('sendMessage', {
    chat_id: chatId,
    text: htmlText,
    parse_mode: 'HTML',
    ...(replyMarkup ? { reply_markup: replyMarkup } : {}),
  });
}

async function sendMenu(
  tgCall: TelegramSender,
  chatId: number,
  lang: Language,
  prefixHtml?: string
) {
  await sendHtmlMessage(
    tgCall,
    chatId,
    formatMainMenuTelegramHtml(lang, prefixHtml),
    mainMenuKeyboard(lang)
  );
}

export async function handleTelegramUpdate(
  update: Record<string, unknown>,
  customSenderOrOptions?: TelegramSender | TelegramUpdateOptions
): Promise<void> {
  const options: TelegramUpdateOptions =
    typeof customSenderOrOptions === 'function'
      ? { sender: customSenderOrOptions }
      : (customSenderOrOptions ?? {});
  const token = process.env.TELEGRAM_BOT_TOKEN?.trim();
  if (!token && !options.sender) return;

  const tgCall: TelegramSender = options.sender ?? defaultTgCall;
  const db = options.db ?? telegramDb;

  const callbackQuery = update.callback_query as
    | {
        id: string;
        data?: string;
        from?: { username?: string; first_name?: string; last_name?: string };
        message?: { chat: { id: number } };
      }
    | undefined;

  if (callbackQuery && callbackQuery.message) {
    const chatId = callbackQuery.message.chat.id;
    const username = extractTelegramUsername(callbackQuery.from, chatId);
    const user = db.getOrUpsertUser(chatId, username);
    const session = getSession(chatId);
    const data = callbackQuery.data || '';

    await tgCall('answerCallbackQuery', { callback_query_id: callbackQuery.id });

    if (data === 'lang:en' || data === 'lang:km') {
      const nextLang: Language = data === 'lang:km' ? 'km' : 'en';
      db.setUserLanguage(chatId, nextLang, username);
      const confirmPrefix =
        nextLang === 'km'
          ? '✅ <b>ភាសាត្រូវបានប្តូរទៅជា ភាសាខ្មែរ។</b>'
          : '✅ <b>Language switched to English.</b>';
      await sendMenu(tgCall, chatId, nextLang, confirmPrefix);
      return;
    }

    if (data === 'menu:home') {
      session.awaitingMode = null;
      await sendMenu(tgCall, chatId, user.language);
      return;
    }

    if (
      data === 'menu:url' ||
      data === 'menu:message' ||
      data === 'menu:document' ||
      data === 'menu:image' ||
      data === 'menu:qr'
    ) {
      const mode = data.replace('menu:', '') as 'url' | 'document' | 'image' | 'message' | 'qr';
      session.awaitingMode = mode;
      await sendHtmlMessage(
        tgCall,
        chatId,
        formatScanPromptTelegramHtml(user.language, mode),
        backMenuKeyboard(user.language)
      );
      return;
    }

    if (data === 'menu:history') {
      const scans = db.getUserHistory(chatId, 8);
      await sendHtmlMessage(
        tgCall,
        chatId,
        formatHistoryTelegramHtml(scans, user.language, user.username),
        backMenuKeyboard(user.language, true)
      );
      return;
    }

    if (data === 'menu:report') {
      const stats = db.getMonthlyReportStats(chatId);
      await sendHtmlMessage(
        tgCall,
        chatId,
        formatMonthlyReportTelegramHtml(stats, user.language),
        backMenuKeyboard(user.language)
      );
      return;
    }

    if (data === 'menu:tips') {
      await sendHtmlMessage(
        tgCall,
        chatId,
        formatTipsTelegramHtml(user.language),
        backMenuKeyboard(user.language)
      );
      return;
    }

    if (data === 'menu:settings') {
      const services = getApiTelemetrySnapshot();
      await sendHtmlMessage(
        tgCall,
        chatId,
        formatSettingsTelegramHtml(user, services, user.language),
        languageKeyboard(user.language, true)
      );
      return;
    }

    if (data === 'menu:language') {
      await sendHtmlMessage(
        tgCall,
        chatId,
        formatLanguagePromptTelegramHtml(user.language),
        languageKeyboard(user.language, true)
      );
      return;
    }

    if (data === 'menu:about') {
      await sendHtmlMessage(
        tgCall,
        chatId,
        formatAboutTelegramHtml(user.language),
        backMenuKeyboard(user.language)
      );
      return;
    }
  }

  const message = update.message as
    | {
        chat: { id: number };
        from?: { username?: string; first_name?: string; last_name?: string };
        text?: string;
        document?: { file_id: string; file_name?: string; file_size?: number };
        photo?: Array<{ file_id: string; file_size?: number }>;
      }
    | undefined;
  if (!message) return;

  const chatId = message.chat.id;
  const username = extractTelegramUsername(message.from, chatId);
  const user = db.getOrUpsertUser(chatId, username);
  const session = getSession(chatId);
  const text = message.text?.trim() || '';
  const cmd = normalizeSlashCommand(text);

  if (cmd === '/start') {
    session.awaitingMode = null;
    await sendHtmlMessage(
      tgCall,
      chatId,
      formatStartWelcomeTelegramHtml(user.username),
      {
        inline_keyboard: [
          [
            { text: '🇰🇭 ភាសាខ្មែរ (Khmer)', callback_data: 'lang:km' },
            { text: '🇬🇧 English', callback_data: 'lang:en' },
          ],
          [{ text: `📋 ${TRANSLATIONS[user.language].menuTitle}`, callback_data: 'menu:home' }],
        ],
      }
    );
    return;
  }

  if (cmd === '/help') {
    await sendHtmlMessage(
      tgCall,
      chatId,
      formatHelpTelegramHtml(user.language),
      backMenuKeyboard(user.language, true)
    );
    return;
  }

  if (cmd === '/scan') {
    session.awaitingMode = null;
    await sendHtmlMessage(
      tgCall,
      chatId,
      formatScanPromptTelegramHtml(user.language, 'all'),
      mainMenuKeyboard(user.language)
    );
    return;
  }

  if (cmd === '/report') {
    const stats = db.getMonthlyReportStats(chatId);
    await sendHtmlMessage(
      tgCall,
      chatId,
      formatMonthlyReportTelegramHtml(stats, user.language),
      backMenuKeyboard(user.language)
    );
    return;
  }

  if (cmd === '/settings') {
    const services = getApiTelemetrySnapshot();
    await sendHtmlMessage(
      tgCall,
      chatId,
      formatSettingsTelegramHtml(user, services, user.language),
      languageKeyboard(user.language, true)
    );
    return;
  }

  if (cmd === '/language') {
    await sendHtmlMessage(
      tgCall,
      chatId,
      formatLanguagePromptTelegramHtml(user.language),
      languageKeyboard(user.language, true)
    );
    return;
  }

  if (cmd === '/history') {
    const scans = db.getUserHistory(chatId, 8);
    await sendHtmlMessage(
      tgCall,
      chatId,
      formatHistoryTelegramHtml(scans, user.language, user.username),
      backMenuKeyboard(user.language, true)
    );
    return;
  }

  if (cmd === '/about') {
    await sendHtmlMessage(
      tgCall,
      chatId,
      formatAboutTelegramHtml(user.language),
      backMenuKeyboard(user.language)
    );
    return;
  }

  if (cmd) {
    const safeCmd = escapeTelegramHtml(cmd);
    const unknownText =
      user.language === 'km'
        ? `ℹ️ <b>មិនស្គាល់ពាក្យបញ្ជា <code>${safeCmd}</code></b>\n\nសូមប្រើ <code>/help</code> ដើម្បីមើលពាក្យបញ្ជាដែលគាំទ្រ ឬចុចម៉ឺនុយខាងក្រោម។`
        : `ℹ️ <b>Unknown command <code>${safeCmd}</code></b>\n\nUse <code>/help</code> to see all supported commands or choose from the menu below.`;
    await sendHtmlMessage(tgCall, chatId, unknownText, backMenuKeyboard(user.language));
    return;
  }

  // File / Photo upload via Telegram
  if (message.document || (message.photo && message.photo.length > 0)) {
    const fileId = message.document?.file_id || message.photo![message.photo!.length - 1].file_id;
    const filename = message.document?.file_name
      ? sanitizePreservedFilename(message.document.file_name)
      : 'telegram_image.jpg';
    await sendHtmlMessage(
      tgCall,
      chatId,
      formatScanningProgressTelegramHtml(user.language, filename)
    );
    try {
      const fileMeta = (await tgCall('getFile', { file_id: fileId })) as {
        ok?: boolean;
        result?: { file_path?: string };
      } | null;
      const filePath = fileMeta?.result?.file_path;
      if (!filePath) throw new Error('Unable to download file from Telegram.');

      const buf = options.downloadFile
        ? await options.downloadFile(filePath)
        : await (async () => {
            const dl = await fetch(`https://api.telegram.org/file/bot${token}/${filePath}`);
            if (!dl.ok) {
              throw new Error(`Unable to download file from Telegram (HTTP ${dl.status}).`);
            }
            return Buffer.from(await dl.arrayBuffer());
          })();
      const mode = message.document ? 'document' : session.awaitingMode === 'qr' ? 'qr' : 'image';
      const report = await scanUploadedFileTarget(buf, filename, mode);
      db.recordScan(chatId, user.username, report);
      session.awaitingMode = null;

      await sendHtmlMessage(
        tgCall,
        chatId,
        formatScanReportTelegramHtml(report, user.language, user.username),
        backMenuKeyboard(user.language, true)
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Scan failed';
      const isApiUnavailable = /unavailable|timeout|429|network|download/i.test(msg);
      await sendHtmlMessage(
        tgCall,
        chatId,
        formatErrorTelegramHtml(user.language, msg, { isApiUnavailable }),
        backMenuKeyboard(user.language)
      );
    }
    return;
  }

  // URL or suspicious message
  if (text) {
    await sendHtmlMessage(
      tgCall,
      chatId,
      formatScanningProgressTelegramHtml(user.language, text)
    );
    try {
      const looksLikeUrl = /^https?:\/\/\S+$/i.test(text) || session.awaitingMode === 'url';
      const report = looksLikeUrl
        ? await scanUrlTarget(text)
        : await scanMessageTarget(text);
      db.recordScan(chatId, user.username, report);
      session.awaitingMode = null;

      await sendHtmlMessage(
        tgCall,
        chatId,
        formatScanReportTelegramHtml(report, user.language, user.username),
        backMenuKeyboard(user.language, true)
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Scan failed';
      const isApiUnavailable = /unavailable|timeout|429|network/i.test(msg);
      await sendHtmlMessage(
        tgCall,
        chatId,
        formatErrorTelegramHtml(user.language, msg, { isApiUnavailable }),
        backMenuKeyboard(user.language)
      );
    }
  }
}

let pollingActive = false;
let lastUpdateOffset = 0;

export function startTelegramPollingIfConfigured() {
  const token = process.env.TELEGRAM_BOT_TOKEN?.trim();
  if (!token || pollingActive) return;
  pollingActive = true;

  const poll = async () => {
    while (pollingActive) {
      try {
        const res = await fetch(
          `https://api.telegram.org/bot${token}/getUpdates?timeout=25&offset=${lastUpdateOffset}`
        );
        if (res.ok) {
          const data = (await res.json()) as {
            ok: boolean;
            result?: Array<Record<string, unknown> & { update_id: number }>;
          };
          if (data.ok && Array.isArray(data.result)) {
            for (const upd of data.result) {
              lastUpdateOffset = Math.max(lastUpdateOffset, upd.update_id + 1);
              await handleTelegramUpdate(upd);
            }
          }
        }
      } catch {
        await new Promise((r) => setTimeout(r, 4000));
      }
    }
  };

  void poll();
}
