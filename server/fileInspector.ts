import path from 'node:path';
import mammoth from 'mammoth';
import jsQR from 'jsqr';
import { PNG } from 'pngjs';
import jpeg from 'jpeg-js';
import type { EvidenceItem } from '../src/shared/types';
import { extractUrlsFromText } from '../src/shared/urlAnalyzer';

export type SupportedDocumentType = 'pdf' | 'doc' | 'docx' | 'txt' | 'png' | 'jpeg';

export const MAX_UPLOAD_BYTES = 10 * 1024 * 1024; // 10 MB

export interface InspectedFileResult {
  valid: boolean;
  detectedType?: SupportedDocumentType;
  mimeType?: string;
  extractedText: string;
  extractedUrls: string[];
  qrPayload?: string;
  evidence: EvidenceItem[];
  errorEn?: string;
  errorKm?: string;
}

export function detectFileSignature(buffer: Buffer, originalName: string): SupportedDocumentType | null {
  const ext = path.extname(originalName).toLowerCase();

  if (buffer.length >= 5 && buffer.subarray(0, 5).toString('ascii') === '%PDF-') {
    return 'pdf';
  }
  if (
    buffer.length >= 8 &&
    buffer[0] === 0x89 &&
    buffer[1] === 0x50 &&
    buffer[2] === 0x4e &&
    buffer[3] === 0x47
  ) {
    return 'png';
  }
  if (buffer.length >= 3 && buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff) {
    return 'jpeg';
  }
  if (
    buffer.length >= 4 &&
    buffer[0] === 0x50 &&
    buffer[1] === 0x4b &&
    buffer[2] === 0x03 &&
    buffer[3] === 0x04 &&
    ext === '.docx'
  ) {
    return 'docx';
  }
  if (
    buffer.length >= 8 &&
    buffer[0] === 0xd0 &&
    buffer[1] === 0xcf &&
    buffer[2] === 0x11 &&
    buffer[3] === 0xe0 &&
    ext === '.doc'
  ) {
    return 'doc';
  }
  if (ext === '.txt') {
    // Reject binary null bytes in .txt
    const sample = buffer.subarray(0, Math.min(buffer.length, 4096));
    if (!sample.includes(0x00)) {
      return 'txt';
    }
  }

  return null;
}

export function decodeQrFromImageBuffer(
  buffer: Buffer,
  type: 'png' | 'jpeg'
): string | null {
  try {
    if (type === 'png') {
      const png = PNG.sync.read(buffer);
      const code = jsQR(new Uint8ClampedArray(png.data), png.width, png.height);
      return code?.data ?? null;
    }
    const raw = jpeg.decode(buffer, { useTArray: true });
    const code = jsQR(new Uint8ClampedArray(raw.data), raw.width, raw.height);
    return code?.data ?? null;
  } catch {
    return null;
  }
}

function extractReadableStringsFromBinary(buffer: Buffer): string {
  const ascii = buffer.toString('latin1');
  const matches = ascii.match(/[\x20-\x7E]{5,}/g) ?? [];
  return matches.join(' ').slice(0, 12000);
}

export async function inspectUploadedFile(
  buffer: Buffer,
  originalName: string,
  mode: 'document' | 'image' | 'qr'
): Promise<InspectedFileResult> {
  if (!buffer || buffer.length === 0) {
    return {
      valid: false,
      extractedText: '',
      extractedUrls: [],
      evidence: [],
      errorEn: 'Uploaded file is empty.',
      errorKm: 'ឯកសារដែលបានផ្ទុកទទេ។',
    };
  }

  if (buffer.length > MAX_UPLOAD_BYTES) {
    return {
      valid: false,
      extractedText: '',
      extractedUrls: [],
      evidence: [],
      errorEn: 'File exceeds the 10 MB maximum size limit.',
      errorKm: 'ទំហំឯកសារលើសពីកម្រិតអតិបរមា 10 MB។',
    };
  }

  const detectedType = detectFileSignature(buffer, originalName);
  if (!detectedType) {
    return {
      valid: false,
      extractedText: '',
      extractedUrls: [],
      evidence: [],
      errorEn: 'Unsupported or mismatched file signature. Allowed: PDF, DOC, DOCX, TXT, JPG, JPEG, PNG.',
      errorKm: 'ប្រភេទឯកសារមិនត្រូវបានគាំទ្រ ឬហត្ថលេខាឯកសារមិនត្រូវគ្នា។ គាំទ្រ៖ PDF, DOC, DOCX, TXT, JPG, JPEG, PNG។',
    };
  }

  if ((mode === 'image' || mode === 'qr') && detectedType !== 'png' && detectedType !== 'jpeg') {
    return {
      valid: false,
      extractedText: '',
      extractedUrls: [],
      evidence: [],
      errorEn: 'Please upload a valid PNG or JPG/JPEG image.',
      errorKm: 'សូមផ្ទុកឡើងរូបភាពប្រភេទ PNG ឬ JPG/JPEG ត្រឹមត្រូវ។',
    };
  }

  const evidence: EvidenceItem[] = [];
  let extractedText = '';
  let qrPayload: string | undefined;
  const mimeMap: Record<SupportedDocumentType, string> = {
    pdf: 'application/pdf',
    doc: 'application/msword',
    docx: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    txt: 'text/plain',
    png: 'image/png',
    jpeg: 'image/jpeg',
  };

  if (detectedType === 'txt') {
    extractedText = buffer.toString('utf8').slice(0, 12000);
  } else if (detectedType === 'docx') {
    try {
      const result = await mammoth.extractRawText({ buffer });
      extractedText = result.value.slice(0, 12000);
    } catch {
      extractedText = extractReadableStringsFromBinary(buffer);
    }
    const rawStr = buffer.toString('latin1');
    if (rawStr.includes('vbaProject.bin') || rawStr.includes('macros/')) {
      evidence.push({
        id: 'doc_embedded_macros',
        category: 'technical',
        severity: 'high',
        weight: 34,
        descriptionEn: 'DOCX archive contains embedded macro/VBA signatures (vbaProject.bin). Macros were NOT executed.',
        descriptionKm: 'ឯកសារ DOCX មានសញ្ញាបង្កប់ Macro/VBA (vbaProject.bin)។ ប្រព័ន្ធមិនបានដំណើរការ Macro ទេ។',
      });
    }
  } else if (detectedType === 'doc') {
    extractedText = extractReadableStringsFromBinary(buffer);
    if (/VBA|Macros|_VBA_PROJECT/i.test(extractedText)) {
      evidence.push({
        id: 'doc_embedded_macros',
        category: 'technical',
        severity: 'high',
        weight: 32,
        descriptionEn: 'Legacy DOC file contains embedded VBA macro indicators. Macros were NOT executed.',
        descriptionKm: 'ឯកសារ DOC មានសញ្ញាបង្កប់ VBA Macro។ ប្រព័ន្ធមិនបានដំណើរការ Macro ទេ។',
      });
    }
  } else if (detectedType === 'pdf') {
    const rawAscii = buffer.toString('latin1');
    // Inspect static PDF threat keywords safely without executing anything
    const hasJs = /\/JavaScript\b|\/JS\b/i.test(rawAscii);
    const hasOpenAction = /\/OpenAction\b|\/AA\b/i.test(rawAscii);
    const hasLaunch = /\/Launch\b/i.test(rawAscii);
    const hasEmbeddedFile = /\/EmbeddedFile\b/i.test(rawAscii);

    if (hasJs || hasLaunch) {
      evidence.push({
        id: 'pdf_active_script_or_launch',
        category: 'technical',
        severity: 'high',
        weight: 35,
        descriptionEn: 'PDF structure contains embedded JavaScript (/JS) or /Launch action tags.',
        descriptionKm: 'រចនាសម្ព័ន្ធ PDF មានបង្កប់កូដ JavaScript (/JS) ឬពាក្យបញ្ជា /Launch។',
      });
    }
    if (hasOpenAction) {
      evidence.push({
        id: 'pdf_open_action',
        category: 'technical',
        severity: 'medium',
        weight: 18,
        descriptionEn: 'PDF includes an automatic /OpenAction trigger.',
        descriptionKm: 'ឯកសារ PDF មានកូដដំណើរការដោយស្វ័យប្រវត្តិ /OpenAction។',
      });
    }
    if (hasEmbeddedFile) {
      evidence.push({
        id: 'pdf_embedded_attachment',
        category: 'technical',
        severity: 'medium',
        weight: 16,
        descriptionEn: 'PDF contains an embedded file attachment (/EmbeddedFile).',
        descriptionKm: 'ឯកសារ PDF មានភ្ជាប់ឯកសារបង្កប់ (/EmbeddedFile)។',
      });
    }

    extractedText = extractReadableStringsFromBinary(buffer);
  } else if (detectedType === 'png' || detectedType === 'jpeg') {
    const decoded = decodeQrFromImageBuffer(buffer, detectedType);
    if (decoded) {
      qrPayload = decoded;
      extractedText = decoded;
      evidence.push({
        id: 'image_qr_detected',
        category: 'technical',
        severity: 'info',
        weight: 0,
        descriptionEn: `Decoded QR code payload: ${decoded.slice(0, 180)}`,
        descriptionKm: `បានអានទិន្នន័យកូដ QR៖ ${decoded.slice(0, 180)}`,
      });
    }
  }

  const extractedUrls = extractUrlsFromText(
    `${extractedText}\n${qrPayload ?? ''}`
  );

  return {
    valid: true,
    detectedType,
    mimeType: mimeMap[detectedType],
    extractedText,
    extractedUrls,
    qrPayload,
    evidence,
  };
}
