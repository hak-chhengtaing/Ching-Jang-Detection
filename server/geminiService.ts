import { GoogleGenAI, ThinkingLevel, Type } from '@google/genai';
import { recordApiMetric } from './threatIntelService';

const GEMINI_TIMEOUT_MS = 25000;

async function withTimeout<T>(promise: Promise<T>, ms: number, label: string): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<T>((_resolve, reject) => {
        timer = setTimeout(() => reject(new Error(`${label} timed out after ${ms}ms`)), ms);
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

export interface GeminiSecurityAssessment {
  available: boolean;
  riskContribution: number; // 0..25 bounded contribution
  summaryEn: string;
  summaryKm: string;
  indicators: Array<{
    severity: 'high' | 'medium' | 'low';
    descriptionEn: string;
    descriptionKm: string;
  }>;
  extractedText?: string;
  extractedUrls?: string[];
  error?: string;
}

function getGeminiClient(): GoogleGenAI | null {
  const apiKey = process.env.GEMINI_API_KEY?.trim();
  if (!apiKey || apiKey === 'MY_GEMINI_API_KEY') return null;
  return new GoogleGenAI({ apiKey });
}

const ASSESSMENT_SCHEMA = {
  type: Type.OBJECT,
  properties: {
    riskContribution: {
      type: Type.INTEGER,
      description: 'Bounded risk signal from 0 (benign) to 25 (strong scam/phishing evidence).',
    },
    summaryEn: {
      type: Type.STRING,
      description: 'Clear, evidence-based explanation in English without claiming 100% certainty.',
    },
    summaryKm: {
      type: Type.STRING,
      description: 'Clear, evidence-based explanation in Khmer (ភាសាខ្មែរ) retaining key technical terms.',
    },
    indicators: {
      type: Type.ARRAY,
      items: {
        type: Type.OBJECT,
        properties: {
          severity: { type: Type.STRING, enum: ['high', 'medium', 'low'] },
          descriptionEn: { type: Type.STRING },
          descriptionKm: { type: Type.STRING },
        },
        required: ['severity', 'descriptionEn', 'descriptionKm'],
      },
    },
    extractedText: {
      type: Type.STRING,
      description: 'OCR or readable text extracted from the image/document when applicable.',
    },
    extractedUrls: {
      type: Type.ARRAY,
      items: { type: Type.STRING },
      description: 'Any URLs found in the content.',
    },
  },
  required: ['riskContribution', 'summaryEn', 'summaryKm', 'indicators'],
};

const SYSTEM_INSTRUCTION = `You are Ching Jang Detection's cybersecurity forensic analyst.
Rules:
1. Never claim something is 100% safe or 100% forged without authoritative verification.
2. Distinguish clearly between suspicious indicators and verified facts.
3. Explain specific phrases, impersonation signals, payment anomalies, or phishing patterns found in the provided input.
4. Keep riskContribution strictly between 0 and 25. Return 0-4 for clearly benign everyday content.
5. Provide both accurate English (summaryEn, descriptionEn) and natural Khmer (summaryKm, descriptionKm).`;

function validateParsedAssessment(rawText: string | undefined): Omit<GeminiSecurityAssessment, 'available'> {
  const trimmed = (rawText ?? '').trim();
  if (!trimmed) {
    throw new Error('Gemini returned an empty response');
  }
  const parsed = JSON.parse(trimmed) as Partial<Omit<GeminiSecurityAssessment, 'available'>>;
  if (
    typeof parsed.summaryEn !== 'string' ||
    !parsed.summaryEn.trim() ||
    typeof parsed.riskContribution !== 'number' ||
    Number.isNaN(parsed.riskContribution)
  ) {
    throw new Error('Gemini response failed structural validation');
  }
  return {
    riskContribution: Math.max(0, Math.min(25, Math.round(parsed.riskContribution))),
    summaryEn: parsed.summaryEn.trim(),
    summaryKm:
      typeof parsed.summaryKm === 'string' && parsed.summaryKm.trim()
        ? parsed.summaryKm.trim()
        : parsed.summaryEn.trim(),
    indicators: Array.isArray(parsed.indicators) ? parsed.indicators.slice(0, 8) : [],
    extractedText: typeof parsed.extractedText === 'string' ? parsed.extractedText : undefined,
    extractedUrls: Array.isArray(parsed.extractedUrls) ? parsed.extractedUrls.slice(0, 10) : [],
  };
}

function formatGeminiError(err: unknown): { isRateLimit: boolean; message: string } {
  const raw = err instanceof Error ? err.message : String(err || 'Gemini request failed');
  if (raw.includes('429') || raw.includes('RESOURCE_EXHAUSTED') || raw.toLowerCase().includes('quota')) {
    return {
      isRateLimit: true,
      message: 'Rate limit or daily quota exceeded (HTTP 429)',
    };
  }
  if (raw.startsWith('{')) {
    try {
      const parsed = JSON.parse(raw) as { error?: { message?: string; code?: number } };
      if (parsed?.error?.message) {
        return {
          isRateLimit: parsed.error.code === 429,
          message: parsed.error.message.slice(0, 180),
        };
      }
    } catch {
      // Fallback to truncated raw message
    }
  }
  return {
    isRateLimit: false,
    message: raw.slice(0, 180),
  };
}

export async function analyzeTextWithGemini(
  kind: 'url_content' | 'message' | 'document_text',
  targetLabel: string,
  content: string
): Promise<GeminiSecurityAssessment> {
  const ai = getGeminiClient();
  if (!ai) {
    return {
      available: false,
      riskContribution: 0,
      summaryEn: 'AI analysis unavailable: GEMINI_API_KEY is not configured.',
      summaryKm: 'ការវិភាគ AI មិនអាចប្រើបានទេ៖ GEMINI_API_KEY មិនទាន់ត្រូវបានកំណត់រចនាសម្ព័ន្ធ។',
      indicators: [],
      error: 'GEMINI_API_KEY missing',
    };
  }

  const start = Date.now();
  try {
    const prompt = `Analyze this ${kind} submission for phishing, fraud, social engineering, impersonation, or suspicious payment/credential requests.
Target: ${targetLabel}
Content (truncated to safe length):
"""
${content.slice(0, 6000)}
"""`;

    const response = await withTimeout(
      ai.models.generateContent({
        model: 'gemini-4-hydrogen',
        contents: prompt,
        config: {
          systemInstruction: SYSTEM_INSTRUCTION,
          responseMimeType: 'application/json',
          responseSchema: ASSESSMENT_SCHEMA,
          thinkingConfig: { thinkingLevel: ThinkingLevel.LOW },
        },
      }),
      GEMINI_TIMEOUT_MS,
      'Gemini text analysis'
    );

    const validated = validateParsedAssessment(response.text);
    const latencyMs = Date.now() - start;
    recordApiMetric('GeminiAI', 'success', latencyMs, 'Available (OK)');

    return {
      available: true,
      ...validated,
    };
  } catch (err) {
    const latencyMs = Date.now() - start;
    const formatted = formatGeminiError(err);
    recordApiMetric('GeminiAI', formatted.isRateLimit ? 'rate_limited' : 'error', latencyMs, formatted.message);
    return {
      available: false,
      riskContribution: 0,
      summaryEn: `AI analysis error: ${formatted.message}.`,
      summaryKm: `កំហុសក្នុងការវិភាគ AI៖ ${formatted.message}។`,
      indicators: [],
      error: formatted.message,
    };
  }
}

export async function analyzeMediaWithGemini(
  kind: 'image' | 'pdf_document',
  filename: string,
  mimeType: string,
  buffer: Buffer,
  contextNote?: string
): Promise<GeminiSecurityAssessment> {
  const ai = getGeminiClient();
  if (!ai) {
    return {
      available: false,
      riskContribution: 0,
      summaryEn: 'AI multimodal analysis unavailable: GEMINI_API_KEY is not configured.',
      summaryKm: 'ការវិភាគរូបភាព/ឯកសារដោយ AI មិនអាចប្រើបានទេ៖ GEMINI_API_KEY មិនទាន់ត្រូវបានកំណត់។',
      indicators: [],
      error: 'GEMINI_API_KEY missing',
    };
  }

  const start = Date.now();
  try {
    const prompt =
      kind === 'image'
        ? `Perform OCR text extraction and cybersecurity scam analysis on this uploaded image (${filename}).
Check for: fake payment receipts/bank slips (inconsistent fonts, dates, amounts, altered references), fake certificates, scam advertisements, suspicious promo/giveaway claims, QR/payment instructions, and any URLs visible in the image.
${contextNote || ''}`
        : `Inspect this uploaded PDF document (${filename}) for fraudulent invoice/receipt patterns, fake organization/bank impersonation, suspicious payment/transfer instructions, inconsistent dates/amounts, and embedded phishing lures. Do not claim it is verified authentic or definitely forged based solely on visual style—report concrete indicators.
${contextNote || ''}`;

    const response = await withTimeout(
      ai.models.generateContent({
        model: 'gemini-4-hydrogen',
        contents: {
          parts: [
            {
              inlineData: {
                mimeType,
                data: buffer.toString('base64'),
              },
            },
            { text: prompt },
          ],
        },
        config: {
          systemInstruction: SYSTEM_INSTRUCTION,
          responseMimeType: 'application/json',
          responseSchema: ASSESSMENT_SCHEMA,
          thinkingConfig: { thinkingLevel: ThinkingLevel.LOW },
        },
      }),
      GEMINI_TIMEOUT_MS,
      'Gemini media analysis'
    );

    const validated = validateParsedAssessment(response.text);
    const latencyMs = Date.now() - start;
    recordApiMetric('GeminiAI', 'success', latencyMs, 'Available (OK)');

    return {
      available: true,
      ...validated,
    };
  } catch (err) {
    const latencyMs = Date.now() - start;
    const formatted = formatGeminiError(err);
    recordApiMetric('GeminiAI', formatted.isRateLimit ? 'rate_limited' : 'error', latencyMs, formatted.message);
    return {
      available: false,
      riskContribution: 0,
      summaryEn: `AI multimodal analysis error: ${formatted.message}.`,
      summaryKm: `កំហុសក្នុងការវិភាគ AI៖ ${formatted.message}។`,
      indicators: [],
      error: formatted.message,
    };
  }
}
