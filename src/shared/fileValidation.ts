import type { Language } from './types';

export const MAX_UPLOAD_SIZE_BYTES = 10 * 1024 * 1024; // 10 MB

export type FileScanMode = 'document' | 'image' | 'qr';

export const DOCUMENT_ALLOWED_EXTENSIONS = [
  '.pdf',
  '.doc',
  '.docx',
  '.txt',
  '.jpg',
  '.jpeg',
  '.png',
] as const;

export const IMAGE_ALLOWED_EXTENSIONS = ['.jpg', '.jpeg', '.png'] as const;

export interface FileLike {
  name: string;
  size: number;
  type?: string;
}

export interface FileValidationResult {
  valid: boolean;
  extension: string;
  errorMessage?: string;
}

export function getAllowedExtensionsForMode(mode: FileScanMode): readonly string[] {
  return mode === 'document' ? DOCUMENT_ALLOWED_EXTENSIONS : IMAGE_ALLOWED_EXTENSIONS;
}

export function extractFileExtension(filename: string): string {
  const trimmed = filename.trim();
  const lastDot = trimmed.lastIndexOf('.');
  if (lastDot <= 0 || lastDot === trimmed.length - 1) {
    return '';
  }
  return trimmed.slice(lastDot).toLowerCase();
}

export function formatFileSize(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) {
    return '0 B';
  }
  if (bytes < 1024) {
    return `${bytes} B`;
  }
  if (bytes < 1024 * 1024) {
    const kb = bytes / 1024;
    return `${kb >= 100 ? Math.round(kb) : kb.toFixed(1).replace(/\.0$/, '')} KB`;
  }
  const mb = bytes / (1024 * 1024);
  return `${mb.toFixed(2).replace(/\.00$/, '').replace(/(\.\d)0$/, '$1')} MB`;
}

export function getReadableFileType(file: FileLike): string {
  const ext = extractFileExtension(file.name);
  const label = ext ? ext.slice(1).toUpperCase() : 'FILE';
  if (file.type && file.type.trim().length > 0) {
    return `${label} (${file.type})`;
  }
  return label;
}

export function validateSelectedFile(
  file: FileLike | null | undefined,
  mode: FileScanMode,
  language: Language
): FileValidationResult {
  if (!file) {
    return {
      valid: false,
      extension: '',
      errorMessage:
        language === 'km'
          ? 'សូមជ្រើសរើសឯកសារជាមុនសិន។'
          : 'សូមជ្រើសរើសឯកសារជាមុនសិន។ (Please select a file first.)',
    };
  }

  const ext = extractFileExtension(file.name);
  const allowed = getAllowedExtensionsForMode(mode);

  if (!ext || !allowed.includes(ext)) {
    const allowedList =
      mode === 'document'
        ? 'PDF, DOC, DOCX, TXT, JPG, JPEG, PNG'
        : 'JPG, JPEG, PNG';
    return {
      valid: false,
      extension: ext,
      errorMessage:
        language === 'km'
          ? `ប្រភេទឯកសារមិនត្រូវបានគាំទ្រទេ។ សូមជ្រើសរើសឯកសារប្រភេទ ${allowedList}។`
          : `ប្រភេទឯកសារមិនត្រូវបានគាំទ្រទេ។ គាំទ្រតែ ${allowedList}។ (Unsupported file format. Allowed: ${allowedList}.)`,
    };
  }

  if (file.size <= 0) {
    return {
      valid: false,
      extension: ext,
      errorMessage:
        language === 'km'
          ? 'ឯកសារដែលបានជ្រើសរើសទទេ មិនមានទិន្នន័យទេ។'
          : 'ឯកសារដែលបានជ្រើសរើសទទេ មិនមានទិន្នន័យទេ។ (The selected file is empty.)',
    };
  }

  if (file.size > MAX_UPLOAD_SIZE_BYTES) {
    return {
      valid: false,
      extension: ext,
      errorMessage:
        language === 'km'
          ? 'ទំហំឯកសារលើសពីដែនកំណត់ 10 MB។ សូមជ្រើសរើសឯកសារដែលមានទំហំតូចជាង 10 MB។'
          : 'ទំហំឯកសារលើសពីដែនកំណត់ 10 MB។ (File size exceeds the 10 MB limit.)',
    };
  }

  return {
    valid: true,
    extension: ext,
  };
}
