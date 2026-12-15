export type Language = 'en' | 'km';

export type ScanType = 'url' | 'document' | 'image' | 'message' | 'qr';

export type RiskLevel =
  | 'LOW'
  | 'POTENTIALLY_SUSPICIOUS'
  | 'MEDIUM'
  | 'HIGH'
  | 'CRITICAL'
  | 'INCONCLUSIVE';

export type DetectionStatus =
  | 'CONFIRMED_MALICIOUS'
  | 'SUSPICIOUS'
  | 'NO_THREAT_DETECTED'
  | 'UNKNOWN'
  | 'INCONCLUSIVE';

export type ThreatIntelSourceName =
  | 'VirusTotal'
  | 'GoogleSafeBrowsing'
  | 'URLhaus'
  | 'PhishTank';

export type ThreatIntelVerdict =
  | 'malicious'
  | 'suspicious'
  | 'clean'
  | 'not_checked'
  | 'unavailable'
  | 'rate_limited'
  | 'error';

export interface ThreatIntelResult {
  source: ThreatIntelSourceName;
  verdict: ThreatIntelVerdict;
  details: string;
  checkedAt: string;
  latencyMs?: number;
}

export interface EvidenceItem {
  id: string;
  category: 'threat_intel' | 'technical' | 'content' | 'ai_analysis' | 'limitation';
  severity: 'high' | 'medium' | 'low' | 'info';
  weight: number;
  descriptionEn: string;
  descriptionKm: string;
}

export interface UrlTechnicalDetails {
  normalizedUrl: string;
  hostname: string;
  protocol: string;
  resolvedIps: string[];
  redirectChain: string[];
  httpStatus?: number;
  pageTitle?: string;
  hasLoginForm?: boolean;
  hasPaymentOrOtpForm?: boolean;
  externalLinksCount?: number;
  downloadLinks?: string[];
  ssl?: {
    valid: boolean;
    issuer?: string;
    subject?: string;
    validTo?: string;
    error?: string;
  };
  fetchError?: string;
}

export interface ScannedFileMetadata {
  originalFilename: string;
  internalFileId: string;
  fileSizeBytes: number;
  mimeType: string;
}

export interface ScanReport {
  scanId: string;
  scanType: ScanType;
  target: string;
  detectionStatus: DetectionStatus;
  riskScore: number;
  riskLevel: RiskLevel;
  evidence: EvidenceItem[];
  threatIntel: ThreatIntelResult[];
  scoreBreakdown: {
    threatIntelPoints: number;
    technicalPoints: number;
    contentPoints: number;
    aiPoints: number;
    totalBeforeCap: number;
  };
  scoreExplanationEn: string;
  scoreExplanationKm: string;
  recommendationEn: string;
  recommendationKm: string;
  limitationsEn: string;
  limitationsKm: string;
  aiSummaryEn?: string;
  aiSummaryKm?: string;
  extractedUrls?: string[];
  extractedTextPreview?: string;
  qrPayload?: string;
  technicalDetails?: UrlTechnicalDetails;
  fileInfo?: ScannedFileMetadata;
  scannedAt: string;
  documentDeleted?: boolean;
}

export interface StoredScanRecord {
  scanId: string;
  ownerUid: string;
  telegramUserId?: string;
  scanType: ScanType;
  targetSummary: string;
  riskScore: number;
  riskLevel: RiskLevel;
  detectionStatus: DetectionStatus;
  language: Language;
  evidenceSummary: string[];
  threatSources: string[];
  scoreExplanation?: string;
  recommendation: string;
  limitations?: string;
  documentDeleted: boolean;
  createdAtMs: number;
}

export interface UserProfileRecord {
  uid: string;
  username: string;
  email: string;
  preferredLanguage: Language;
  accountStatus: 'active' | 'suspended';
  telegramUserId?: string;
  createdAtMs: number;
}

export type ApiAvailabilityStatus = 'Available' | 'Unavailable' | 'Error' | 'Checking';

export interface ApiServiceTelemetry {
  name: string;
  keyRequired: boolean;
  configured: boolean;
  status: ApiAvailabilityStatus;
  statusReason: string;
  totalRequests: number;
  successCount: number;
  errorCount: number;
  rateLimitCount: number;
  lastStatus: string;
  lastCheckedAt: string | null;
  avgLatencyMs: number;
}

export interface SystemLogRecord {
  logId: string;
  ownerUid: string;
  eventType: 'scan' | 'api_error' | 'security_block' | 'admin_action' | 'bot_event';
  severity: 'info' | 'warning' | 'error';
  message: string;
  createdAtMs: number;
}
