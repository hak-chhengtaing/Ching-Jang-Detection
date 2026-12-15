import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { TelegramBotDatabase } from './telegramStore';
import { handleTelegramUpdate, type TelegramSender } from './telegramBot';
import {
  escapeTelegramHtml,
  formatScanReportTelegramHtml,
  truncateTelegramHtml,
} from './telegramFormatter';
import type { ScanReport } from '../src/shared/types';

function createTempDb(): { db: TelegramBotDatabase; cleanup: () => void } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'komnot-tg-test-'));
  const dbPath = path.join(dir, 'bot_db.json');
  const db = new TelegramBotDatabase(dbPath);
  return {
    db,
    cleanup: () => {
      fs.rmSync(dir, { recursive: true, force: true });
    },
  };
}

function createMockSender() {
  const sent: Array<{ method: string; body: Record<string, unknown> }> = [];
  const sender: TelegramSender = async (method, body) => {
    sent.push({ method, body });
    if (method === 'getFile') {
      return { ok: true, result: { file_path: 'documents/mock_file.bin' } };
    }
    return { ok: true, result: { message_id: sent.length } };
  };
  return { sent, sender };
}

function assertValidBalancedTelegramHtml(html: string) {
  const stack: string[] = [];
  const tagRe = /<\/?([a-zA-Z0-9]+)(?:\s[^>]*)?>/g;
  let match: RegExpExecArray | null;
  while ((match = tagRe.exec(html)) !== null) {
    const full = match[0];
    const tag = match[1].toLowerCase();
    assert.ok(
      ['b', 'i', 'code', 'pre', 'blockquote'].includes(tag),
      `Unsupported Telegram HTML tag <${tag}> found in: ${html}`
    );
    if (full.startsWith('</')) {
      const top = stack.pop();
      assert.equal(top, tag, `Mismatched closing </${tag}> (expected </${top}>)`);
    } else {
      stack.push(tag);
    }
  }
  assert.equal(stack.length, 0, `Unclosed Telegram HTML tags remaining: ${stack.join(', ')}`);
}

test('Telegram bot slash commands return formatted HTML with emoji headings in Khmer and English', async () => {
  const { db, cleanup } = createTempDb();
  const { sent, sender } = createMockSender();

  try {
    const chatId = 900101;
    const from = { username: 'sokha_kh', first_name: 'សុខា' };

    const commands = [
      '/start',
      '/help',
      '/scan',
      '/history',
      '/report',
      '/settings',
      '/language',
      '/about',
      '/unknown_<script>',
    ];

    for (const cmd of commands) {
      await handleTelegramUpdate(
        { message: { chat: { id: chatId }, from, text: cmd } },
        { sender, db }
      );
    }

    const messages = sent.filter((m) => m.method === 'sendMessage');
    assert.equal(messages.length, commands.length);

    for (const msg of messages) {
      assert.equal(msg.body.parse_mode, 'HTML');
      const text = String(msg.body.text);
      assertValidBalancedTelegramHtml(text);
    }

    assert.match(String(messages[0].body.text), /🛡️ <b>Komnot/);
    assert.match(String(messages[1].body.text), /មគ្គុទ្ទេសក៍ប្រើប្រាស់ Komnot/);
    assert.match(String(messages[2].body.text), /មជ្ឈមណ្ឌលស្កេនសន្តិសុខ/);
    assert.match(String(messages[4].body.text), /របាយការណ៍ការពារប្រចាំខែ/);
    assert.match(String(messages[5].body.text), /ការកំណត់គណនី និងប្រព័ន្ធ/);
    assert.match(String(messages[8].body.text), /&lt;script&gt;/);

    // Switch language via callback query to English and verify /help + /report in English
    await handleTelegramUpdate(
      {
        callback_query: {
          id: 'cb-lang-en',
          data: 'lang:en',
          from,
          message: { chat: { id: chatId } },
        },
      },
      { sender, db }
    );

    await handleTelegramUpdate(
      { message: { chat: { id: chatId }, from, text: '/help@komnot_bot' } },
      { sender, db }
    );
    const helpEn = String(sent.filter((m) => m.method === 'sendMessage').at(-1)?.body.text);
    assert.match(helpEn, /Komnot Command Guide/);
    assertValidBalancedTelegramHtml(helpEn);
  } finally {
    cleanup();
  }
});

test('Telegram callback buttons cover every scan mode and menu route cleanly', async () => {
  const { db, cleanup } = createTempDb();
  const { sent, sender } = createMockSender();

  try {
    const chatId = 900202;
    const from = { first_name: 'វណ្ណៈ', last_name: 'សុខ' };
    const callbacks = [
      'menu:url',
      'menu:document',
      'menu:image',
      'menu:message',
      'menu:qr',
      'menu:history',
      'menu:report',
      'menu:tips',
      'menu:settings',
      'menu:language',
      'menu:about',
      'menu:home',
    ];

    for (let i = 0; i < callbacks.length; i += 1) {
      await handleTelegramUpdate(
        {
          callback_query: {
            id: `cb-${i}`,
            data: callbacks[i],
            from,
            message: { chat: { id: chatId } },
          },
        },
        { sender, db }
      );
    }

    const acks = sent.filter((m) => m.method === 'answerCallbackQuery');
    const msgs = sent.filter((m) => m.method === 'sendMessage');
    assert.equal(acks.length, callbacks.length);
    assert.equal(msgs.length, callbacks.length);
    for (const msg of msgs) {
      assert.equal(msg.body.parse_mode, 'HTML');
      assertValidBalancedTelegramHtml(String(msg.body.text));
    }
  } finally {
    cleanup();
  }
});

test('Telegram bot scans dangerous Khmer-named files, suspicious URLs, scam messages, clean URLs, and updates real /report DB stats', async () => {
  const { db, cleanup } = createTempDb();
  const { sent, sender } = createMockSender();
  const origFetch = globalThis.fetch;

  // Mock external threat-intel fetch so tests are fast, deterministic, and offline-safe
  globalThis.fetch = (async (input: RequestInfo | URL) => {
    const url = String(input);
    if (url.includes('phishtank.com')) {
      return new Response('Too Many Requests', { status: 429 });
    }
    throw new Error(`Blocked unexpected network call in test: ${url}`);
  }) as typeof fetch;

  try {
    const chatId = 900303;
    const from = { username: 'dara_sec<test>', first_name: 'តារា' };

    // 1. Dangerous PDF file upload with Khmer Unicode filename + special HTML characters
    const maliciousPdfPayload = Buffer.from(
      '%PDF-1.4\n' +
        '1 0 obj\n<< /Type /Catalog /OpenAction 2 0 R /AA << /O 2 0 R >> >>\nendobj\n' +
        '2 0 obj\n<< /S /JavaScript /JS (app.launchURL("http://paypa1-secure-verify.tk/login?otp=1")) /Launch /URI >>\n' +
        'URGENT! Your ABA Bank account is suspended. Send OTP code 123456 immediately via http://paypa1-secure-verify.tk/login?otp=1 to claim prize!\n' +
        '%%EOF',
      'utf8'
    );
    await handleTelegramUpdate(
      {
        message: {
          chat: { id: chatId },
          from,
          document: {
            file_id: 'doc-danger-1',
            file_name: 'សៀវភៅស្រាវជ្រាវ <2> & ប្រាក់រង្វាន់.pdf',
            file_size: maliciousPdfPayload.length,
          },
        },
      },
      {
        sender,
        db,
        downloadFile: async () => maliciousPdfPayload,
      }
    );

    const fileMessages = sent.filter((m) => m.method === 'sendMessage');
    assert.equal(fileMessages.length, 2); // Progress message + Final scan report
    const dangerReportText = String(fileMessages[1].body.text);
    assertValidBalancedTelegramHtml(dangerReportText);
    assert.match(dangerReportText, /🔴 <b>គ្រោះថ្នាក់ - សូមកុំបើកឯកសារនេះ!<\/b>/);
    assert.match(
      dangerReportText,
      /<blockquote>សៀវភៅស្រាវជ្រាវ &lt;2&gt; &amp; ប្រាក់រង្វាន់\.pdf<\/blockquote>/
    );
    assert.match(dangerReportText, /📊 <b>ពិន្ទុហានិភ័យ:<\/b>/);
    assert.match(dangerReportText, /⚠️ <b>មូលហេតុ:<\/b>/);
    assert.match(dangerReportText, /🔍 <b>ការវិភាគ:<\/b>/);
    assert.match(dangerReportText, /🚨 <b>សេចក្តីសម្រេច:<\/b>/);
    assert.match(dangerReportText, /🛠️ <b>អ្វីដែលត្រូវធ្វើបន្ទាប់:<\/b>/);
    assert.match(dangerReportText, /👤 <b>ឈ្មោះអ្នកប្រើ:<\/b> @dara_sec&lt;test&gt;/);

    // 2. Suspicious phishing URL scan
    await handleTelegramUpdate(
      {
        message: {
          chat: { id: chatId },
          from,
          text: 'http://paypa1-secure-verify.tk/login?otp=1',
        },
      },
      { sender, db }
    );
    const urlReportText = String(sent.filter((m) => m.method === 'sendMessage').at(-1)?.body.text);
    assertValidBalancedTelegramHtml(urlReportText);
    assert.match(urlReportText, /🔗 <b>លីង\/URL ដែលបានពិនិត្យ:<\/b>/);
    // PhishTank rate-limit (429) must honestly appear as unavailable in the formatted report
    assert.match(urlReportText, /PhishTank: <b>មិនអាចប្រើបាន<\/b>/);

    // 3. Dangerous/suspicious scam message scan
    await handleTelegramUpdate(
      {
        message: {
          chat: { id: chatId },
          from,
          text: 'URGENT! Your ABA Bank account is suspended. Send OTP code 123456 immediately via http://aba-verify.xyz to claim prize!',
        },
      },
      { sender, db }
    );
    const msgReportText = String(sent.filter((m) => m.method === 'sendMessage').at(-1)?.body.text);
    assertValidBalancedTelegramHtml(msgReportText);
    assert.match(msgReportText, /💬 <b>សារដែលបានពិនិត្យ:<\/b>/);

    // 4. Verify invalid/SSRF URL triggers clean formatted error message
    await handleTelegramUpdate(
      {
        message: {
          chat: { id: chatId },
          from,
          text: 'http://127.0.0.1/admin',
        },
      },
      { sender, db }
    );
    const errorReply = String(sent.filter((m) => m.method === 'sendMessage').at(-1)?.body.text);
    assertValidBalancedTelegramHtml(errorReply);
    assert.match(errorReply, /❌ <b>មិនអាចបញ្ចប់ការស្កេនបានទេ<\/b>/);

    // 5. Verify /report reflects real persisted database totals (1 file, 1 url, 1 message = 3 scans)
    await handleTelegramUpdate(
      {
        message: {
          chat: { id: chatId },
          from,
          text: '/report',
        },
      },
      { sender, db }
    );
    const monthlyReport = String(sent.filter((m) => m.method === 'sendMessage').at(-1)?.body.text);
    assertValidBalancedTelegramHtml(monthlyReport);
    assert.match(monthlyReport, /🛡️ <b>របាយការណ៍ការពារប្រចាំខែ/);
    assert.match(monthlyReport, /🔎 ការពិនិត្យសរុប៖ <b>3<\/b>/);
    assert.match(monthlyReport, /📎 ឯកសារដែលបានស្កេន៖ <b>1<\/b>/);
    assert.match(monthlyReport, /🔗 លីង\/URL ដែលបានពិនិត្យ៖ <b>1<\/b>/);
    assert.match(monthlyReport, /💬 សារដែលបានពិនិត្យ៖ <b>1<\/b>/);
    assert.match(monthlyReport, /💚 សូមអរគុណដែលបានប្រើ <b>Komnot<\/b>។/);

    // 6. Verify /history lists real scans
    await handleTelegramUpdate(
      {
        message: {
          chat: { id: chatId },
          from,
          text: '/history',
        },
      },
      { sender, db }
    );
    const historyReply = String(sent.filter((m) => m.method === 'sendMessage').at(-1)?.body.text);
    assertValidBalancedTelegramHtml(historyReply);
    assert.match(historyReply, /ប្រវត្តិស្កេនថ្មីៗ \(3 ករណីចុងក្រោយ\)/);
    assert.match(historyReply, /សៀវភៅស្រាវជ្រាវ &lt;2&gt; &amp; ប្រាក់រង្វាន់\.pdf/);
  } finally {
    globalThis.fetch = origFetch;
    cleanup();
  }
});

test('Telegram formatter formats safe results cleanly and safely truncates >4096-char messages with balanced HTML tags', () => {
  const nowIso = new Date().toISOString();
  const safeReport: ScanReport = {
    scanId: 'scan_safe_01',
    scanType: 'document',
    target: 'សៀវភៅស្រាវជ្រាវ (2).pdf',
    riskScore: 0,
    riskLevel: 'LOW',
    detectionStatus: 'NO_THREAT_DETECTED',
    aiSummaryEn: 'No malicious indicators detected.',
    aiSummaryKm: 'មិនទាន់រកឃើញសញ្ញាមេរោគ ឬការក្លែងបន្លំនៅក្នុងឯកសារនេះទេ។',
    scoreBreakdown: {
      threatIntelPoints: 0,
      technicalPoints: 0,
      contentPoints: 0,
      aiPoints: 0,
      totalBeforeCap: 0,
    },
    scoreExplanationEn: 'Score 0/100',
    scoreExplanationKm: 'ពិន្ទុ 0/100',
    evidence: [],
    recommendationEn: 'Stay vigilant.',
    recommendationKm: 'ប្រុងប្រយ័ត្នជានិច្ច។',
    limitationsEn: 'Static analysis only.',
    limitationsKm: 'ការត្រួតពិនិត្យឋិតិវន្តប៉ុណ្ណោះ។',
    threatIntel: [
      { source: 'VirusTotal', verdict: 'clean', details: '0 detections', checkedAt: nowIso },
    ],
    scannedAt: nowIso,
  };

  const formattedSafe = formatScanReportTelegramHtml(safeReport, 'km', 'សុខា');
  assertValidBalancedTelegramHtml(formattedSafe);
  assert.match(formattedSafe, /🟢 <b>មិនមានបញ្ហា/);
  assert.match(formattedSafe, /<blockquote>សៀវភៅស្រាវជ្រាវ \(2\)\.pdf<\/blockquote>/);

  // Truncation test with very long target containing nested tags & HTML special chars
  const hugeText = `<b>${escapeTelegramHtml('តេស្ត_<unsafe>&" '.repeat(400))}</b>`;
  const truncated = truncateTelegramHtml(hugeText, 3900);
  assert.ok(truncated.length <= 3900, `Expected <= 3900 chars, got ${truncated.length}`);
  assertValidBalancedTelegramHtml(truncated);
});
