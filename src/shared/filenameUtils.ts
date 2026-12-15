import path from 'node:path';
import crypto from 'node:crypto';

const CONTROL_CHARS_RE = /[\u0000-\u001F\u007F]/g;

/**
 * Recovers UTF-8 filenames that were decoded as ISO-8859-1 (Latin-1) by
 * multipart parsers (such as busboy/multer default defParamCharset='latin1').
 * Never corrupts strings that already contain valid non-Latin-1 Unicode (e.g., Khmer).
 */
export function decodeMultipartFilename(rawFilename: string): string {
  if (!rawFilename) return 'uploaded_file';

  let candidate = rawFilename;

  // Check if all code units fit in Latin-1 (0x00..0xFF) and there are high bytes (>= 0x80).
  // If any code unit is > 0xFF (such as Khmer \u1780-\u17FF), the string is already Unicode.
  let allLatin1 = true;
  let hasHighByte = false;
  for (let i = 0; i < rawFilename.length; i++) {
    const code = rawFilename.charCodeAt(i);
    if (code > 0xff) {
      allLatin1 = false;
      break;
    }
    if (code >= 0x80) {
      hasHighByte = true;
    }
  }

  if (allLatin1 && hasHighByte) {
    try {
      const latin1Bytes = Buffer.from(rawFilename, 'latin1');
      const decoder = new TextDecoder('utf-8', { fatal: true });
      const decoded = decoder.decode(latin1Bytes);
      // Verify re-encoding matches and decoded contains multi-byte characters
      if (decoded && decoded !== rawFilename) {
        candidate = decoded;
      }
    } catch {
      // Not a Latin-1-encoded UTF-8 byte sequence; keep original string
    }
  }

  return sanitizePreservedFilename(candidate);
}

/**
 * Preserves full Unicode characters (Khmer, spaces, parentheses, digits)
 * while stripping directory traversal segments and ASCII control characters.
 */
export function sanitizePreservedFilename(filename: string): string {
  const cleaned = filename
    .replace(CONTROL_CHARS_RE, '')
    .split(/[\\/]/)
    .pop()
    ?.trim();

  if (!cleaned || cleaned === '.' || cleaned === '..') {
    return 'uploaded_file';
  }

  return cleaned.normalize('NFC');
}

/**
 * Generates an ASCII-only internal storage identifier while keeping the
 * original Unicode filename completely separate for display and downloads.
 */
export function generateInternalSafeFilename(
  originalFilename: string,
  scanId?: string
): string {
  const ext = path.extname(originalFilename).toLowerCase().replace(/[^.a-z0-9]/g, '');
  const safeExt = ext && ext.length <= 10 ? ext : '';
  const idPart = scanId
    ? scanId.replace(/[^a-zA-Z0-9_-]/g, '')
    : crypto.randomBytes(8).toString('hex').toUpperCase();
  return `internal_${idPart}${safeExt}`;
}

function encodeRFC5987ValueChars(str: string): string {
  return encodeURIComponent(str).replace(/['()*!]/g, (c) =>
    `%${c.charCodeAt(0).toString(16).toUpperCase()}`
  );
}

/**
 * Builds an RFC 6266 / RFC 5987 compliant Content-Disposition header supporting
 * both ASCII fallback (`filename="..."`) and full UTF-8 (`filename*=UTF-8''...`).
 */
export function buildContentDispositionHeader(
  originalFilename: string,
  disposition: 'attachment' | 'inline' = 'attachment'
): string {
  const safeOriginal = sanitizePreservedFilename(originalFilename);
  const ext = path.extname(safeOriginal).replace(/[^\x20-\x7E]/g, '');
  const baseAscii = safeOriginal
    .slice(0, safeOriginal.length - path.extname(safeOriginal).length)
    .replace(/[^\x20-\x7E]/g, '')
    .replace(/["\\]/g, '_')
    .replace(/^[\s._-]+|[\s._-]+$/g, '')
    .trim();

  const fallbackName = `${baseAscii || 'scan_file'}${ext || ''}`.replace(/["\\]/g, '_');
  const encodedUtf8 = encodeRFC5987ValueChars(safeOriginal);

  return `${disposition}; filename="${fallbackName}"; filename*=UTF-8''${encodedUtf8}`;
}
