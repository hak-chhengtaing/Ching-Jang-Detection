import crypto from 'node:crypto';
import type { EvidenceItem, ScanReport, ThreatIntelResult } from '../src/shared/types';
import {
  analyzeUrlHeuristics,
  extractUrlsFromText,
  validateSafeHttpUrl,
} from '../src/shared/urlAnalyzer';
import { analyzeMessageHeuristics } from '../src/shared/messageAnalyzer';
import { calculateEvidenceRiskScore } from '../src/shared/riskEngine';
import { safeInspectUrl } from './ssrfFetch';
import { runThreatIntelligenceChecks } from './threatIntelService';
import {
  analyzeMediaWithGemini,
  analyzeTextWithGemini,
  type GeminiSecurityAssessment,
} from './geminiService';
import { inspectUploadedFile } from './fileInspector';
import {
  generateInternalSafeFilename,
  sanitizePreservedFilename,
} from '../src/shared/filenameUtils';

function makeScanId(): string {
  return `SG_${crypto.randomBytes(5).toString('hex').toUpperCase()}`;
}

function buildRecommendations(
  riskScore: number,
  detectionStatus: ScanReport['detectionStatus']
): { en: string; km: string } {
  if (detectionStatus === 'CONFIRMED_MALICIOUS' || riskScore >= 61) {
    return {
      en: 'HIGH RISK WARNING: Do NOT open links, enter passwords, share OTP codes, or transfer money. Block the sender and verify independently via official channels.',
      km: 'ការព្រមានហានិភ័យខ្ពស់៖ កុំបើកតំណភ្ជាប់ កុំបញ្ចូលពាក្យសម្ងាត់ កុំផ្តល់លេខកូដ OTP ឬផ្ទេរប្រាក់ជាដាច់ខាត។ សូមផ្ទៀងផ្ទាត់តាមបណ្តាញផ្លូវការដោយឯករាជ្យ។',
    };
  }
  if (riskScore >= 21 || detectionStatus === 'SUSPICIOUS') {
    return {
      en: 'Proceed with caution. Do not submit sensitive credentials, banking details, or payments until you independently verify the organization and destination.',
      km: 'សូមប្រុងប្រយ័ត្ន។ កុំបញ្ចូលព័ត៌មានសម្ងាត់ ព័ត៌មានធនាគារ ឬធ្វើការទូទាត់ រហូតដល់អ្នកផ្ទៀងផ្ទាត់អង្គភាព និងគោលដៅដោយឯករាជ្យ។',
    };
  }
  if (detectionStatus === 'INCONCLUSIVE' || detectionStatus === 'UNKNOWN') {
    return {
      en: 'Verification could not be completed with available sources. Treat unknown links or unsolicited files cautiously and verify through official websites.',
      km: 'មិនអាចបញ្ចប់ការផ្ទៀងផ្ទាត់ជាមួយប្រភពដែលមានបានទេ។ សូមប្រុងប្រយ័ត្នចំពោះតំណភ្ជាប់ ឬឯកសារដែលមិនស្គាល់ប្រភព។',
    };
  }
  return {
    en: 'No confirmed threats were detected in checked sources, though a clean scan never guarantees 100% safety. Always verify domains before entering sensitive data.',
    km: 'មិនទាន់រកឃើញការគំរាមកំហែងដែលបានបញ្ជាក់ទេ ប៉ុន្តែការស្កេនស្អាតមិនធានាសុវត្ថិភាព 100% ឡើយ។ សូមផ្ទៀងផ្ទាត់ដែនជានិច្ចមុនបញ្ចូលទិន្នន័យសំខាន់។',
  };
}

export async function scanUrlTarget(rawUrl: string): Promise<ScanReport> {
  const validation = validateSafeHttpUrl(rawUrl);
  if (!validation.valid || !validation.normalizedUrl || !validation.parsed) {
    throw new Error(validation.errorEn || 'Invalid URL');
  }

  const normalizedUrl = validation.normalizedUrl;
  const heuristicEvidence = analyzeUrlHeuristics(validation.parsed);

  const [inspectResult, threatIntel] = await Promise.all([
    safeInspectUrl(normalizedUrl),
    runThreatIntelligenceChecks(normalizedUrl),
  ]);

  let aiRisk = 0;
  let aiSummaryEn: string | undefined;
  let aiSummaryKm: string | undefined;
  const aiIndicators: EvidenceItem[] = [];

  if (inspectResult.htmlSnippet || inspectResult.details.pageTitle) {
    const aiRes = await analyzeTextWithGemini(
      'url_content',
      normalizedUrl,
      `Title: ${inspectResult.details.pageTitle ?? 'N/A'}\nContent: ${inspectResult.htmlSnippet}`
    );
    if (aiRes.available) {
      aiRisk = aiRes.riskContribution;
      aiSummaryEn = aiRes.summaryEn;
      aiSummaryKm = aiRes.summaryKm;
      aiRes.indicators.forEach((ind, idx) => {
        aiIndicators.push({
          id: `ai_url_ind_${idx}`,
          category: 'ai_analysis',
          severity: ind.severity,
          weight: 0,
          descriptionEn: `AI observation: ${ind.descriptionEn}`,
          descriptionKm: `ការសង្កេតរបស់ AI៖ ${ind.descriptionKm}`,
        });
      });
    } else {
      aiSummaryEn = aiRes.summaryEn;
      aiSummaryKm = aiRes.summaryKm;
    }
  }

  const allEvidence: EvidenceItem[] = [
    ...heuristicEvidence,
    ...inspectResult.evidence,
    ...aiIndicators,
  ];

  const checkedThreatIntelCount = threatIntel.filter(
    (t) => t.verdict === 'malicious' || t.verdict === 'suspicious' || t.verdict === 'clean'
  ).length;

  const hasSufficientInspectionData =
    Boolean(inspectResult.details.httpStatus) ||
    checkedThreatIntelCount > 0 ||
    (inspectResult.details.resolvedIps.length > 0 && !inspectResult.details.fetchError);

  if (!hasSufficientInspectionData && inspectResult.details.fetchError) {
    allEvidence.push({
      id: 'url_fetch_unreachable',
      category: 'limitation',
      severity: 'info',
      weight: 0,
      descriptionEn: `Target inspection incomplete: ${inspectResult.details.fetchError}.`,
      descriptionKm: `ការត្រួតពិនិត្យគោលដៅមិនពេញលេញ៖ ${inspectResult.details.fetchError}។`,
    });
  }

  const scoring = calculateEvidenceRiskScore({
    evidence: allEvidence,
    threatIntel,
    hasSufficientInspectionData,
    aiConfidenceRisk: aiRisk,
    aiVerdictNoteEn: aiSummaryEn,
    aiVerdictNoteKm: aiSummaryKm,
  });

  const recs = buildRecommendations(scoring.riskScore, scoring.detectionStatus);
  const unavailableApis = threatIntel
    .filter((t) => t.verdict === 'not_checked' || t.verdict === 'unavailable' || t.verdict === 'rate_limited' || t.verdict === 'error')
    .map((t) => t.source);

  const limitationsEn =
    unavailableApis.length > 0
      ? `Limited external verification: ${unavailableApis.join(', ')} could not complete verification. Dynamic client-side JavaScript pages are not executed in a browser.`
      : 'Static/HTTP inspection only; client-side JavaScript redirects or post-login content are not executed.';
  const limitationsKm =
    unavailableApis.length > 0
      ? `ការផ្ទៀងផ្ទាត់ខាងក្រៅមានកំណត់៖ ${unavailableApis.join(', ')} មិនអាចផ្ទៀងផ្ទាត់បានពេញលេញទេ។ ទំព័រ JavaScript ថាមវន្តមិនត្រូវបានដំណើរការក្នុងកម្មវិធីរុករកឡើយ។`
      : 'ការត្រួតពិនិត្យតាម HTTP ឋិតិវន្តប៉ុណ្ណោះ; កូដ JavaScript ផ្នែកអតិថិជនមិនត្រូវបានដំណើរការឡើយ។';

  return {
    scanId: makeScanId(),
    scanType: 'url',
    target: normalizedUrl,
    detectionStatus: scoring.detectionStatus,
    riskScore: scoring.riskScore,
    riskLevel: scoring.riskLevel,
    evidence: scoring.deduplicatedEvidence,
    threatIntel,
    scoreBreakdown: scoring.scoreBreakdown,
    scoreExplanationEn: scoring.scoreExplanationEn,
    scoreExplanationKm: scoring.scoreExplanationKm,
    recommendationEn: recs.en,
    recommendationKm: recs.km,
    limitationsEn,
    limitationsKm,
    aiSummaryEn,
    aiSummaryKm,
    technicalDetails: inspectResult.details,
    scannedAt: new Date().toISOString(),
  };
}

export async function scanMessageTarget(messageText: string): Promise<ScanReport> {
  const cleaned = messageText.trim().slice(0, 12000);
  if (!cleaned) {
    throw new Error('Message content cannot be empty.');
  }

  const heuristics = analyzeMessageHeuristics(cleaned);
  let threatIntel: ThreatIntelResult[] = [];
  const urlEvidence: EvidenceItem[] = [];

  const firstUrlCheck =
    heuristics.extractedUrls.length > 0
      ? validateSafeHttpUrl(heuristics.extractedUrls[0])
      : null;

  if (firstUrlCheck?.valid && firstUrlCheck.parsed) {
    urlEvidence.push(...analyzeUrlHeuristics(firstUrlCheck.parsed));
  }

  const [tiRes, aiRes] = await Promise.all([
    firstUrlCheck?.valid && firstUrlCheck.normalizedUrl
      ? runThreatIntelligenceChecks(firstUrlCheck.normalizedUrl)
      : Promise.resolve([] as ThreatIntelResult[]),
    analyzeTextWithGemini('message', 'Submitted Message', cleaned),
  ]);
  threatIntel = tiRes;
  const aiIndicators: EvidenceItem[] = aiRes.available
    ? aiRes.indicators.map((ind, idx) => ({
        id: `ai_msg_ind_${idx}`,
        category: 'ai_analysis',
        severity: ind.severity,
        weight: 0,
        descriptionEn: `AI phrase analysis: ${ind.descriptionEn}`,
        descriptionKm: `ការវិភាគឃ្លារបស់ AI៖ ${ind.descriptionKm}`,
      }))
    : [];

  const scoring = calculateEvidenceRiskScore({
    evidence: [...heuristics.evidence, ...urlEvidence, ...aiIndicators],
    threatIntel,
    hasSufficientInspectionData: true,
    aiConfidenceRisk: aiRes.available ? aiRes.riskContribution : 0,
    aiVerdictNoteEn: aiRes.summaryEn,
    aiVerdictNoteKm: aiRes.summaryKm,
  });

  const recs = buildRecommendations(scoring.riskScore, scoring.detectionStatus);

  return {
    scanId: makeScanId(),
    scanType: 'message',
    target: cleaned.length > 80 ? `${cleaned.slice(0, 77)}...` : cleaned,
    detectionStatus: scoring.detectionStatus,
    riskScore: scoring.riskScore,
    riskLevel: scoring.riskLevel,
    evidence: scoring.deduplicatedEvidence,
    threatIntel,
    scoreBreakdown: scoring.scoreBreakdown,
    scoreExplanationEn: scoring.scoreExplanationEn,
    scoreExplanationKm: scoring.scoreExplanationKm,
    recommendationEn: recs.en,
    recommendationKm: recs.km,
    limitationsEn: 'Social engineering detection evaluates text indicators and extracted URLs; verify sender identity directly via official phone numbers or apps.',
    limitationsKm: 'ការវិភាគសារពិនិត្យលើសញ្ញាអត្ថបទ និងតំណភ្ជាប់ URL ប៉ុណ្ណោះ; សូមផ្ទៀងផ្ទាត់អត្តសញ្ញាណអ្នកផ្ញើតាមលេខទូរស័ព្ទ ឬកម្មវិធីផ្លូវការ។',
    aiSummaryEn: aiRes.summaryEn,
    aiSummaryKm: aiRes.summaryKm,
    extractedUrls: heuristics.extractedUrls,
    scannedAt: new Date().toISOString(),
  };
}

export async function scanUploadedFileTarget(
  buffer: Buffer,
  filename: string,
  mode: 'document' | 'image' | 'qr',
  manualQrPayload?: string
): Promise<ScanReport> {
  const scanId = makeScanId();
  const preservedFilename = filename ? sanitizePreservedFilename(filename) : '';
  const internalFileId = preservedFilename
    ? generateInternalSafeFilename(preservedFilename, scanId)
    : undefined;
  let detectedMimeType = 'application/octet-stream';

  let qrText = manualQrPayload?.trim() || '';
  let inspectedText = '';
  let extractedUrls: string[] = [];
  const fileEvidence: EvidenceItem[] = [];
  let aiRes: GeminiSecurityAssessment = {
    available: false,
    riskContribution: 0,
    summaryEn: '',
    summaryKm: '',
    indicators: [],
  };

  if (buffer.length > 0) {
    const inspected = await inspectUploadedFile(buffer, preservedFilename || 'uploaded_file', mode);
    if (!inspected.valid) {
      throw new Error(inspected.errorEn || 'Invalid file');
    }
    detectedMimeType = inspected.mimeType || 'application/octet-stream';
    fileEvidence.push(...inspected.evidence);
    inspectedText = inspected.extractedText;
    extractedUrls = [...inspected.extractedUrls];
    if (inspected.qrPayload) qrText = inspected.qrPayload;

    if (inspected.detectedType === 'png' || inspected.detectedType === 'jpeg') {
      aiRes = await analyzeMediaWithGemini(
        'image',
        preservedFilename || 'uploaded_image',
        inspected.mimeType!,
        buffer,
        qrText ? `Decoded QR payload: ${qrText}` : undefined
      );
    } else if (inspected.detectedType === 'pdf') {
      aiRes = await analyzeMediaWithGemini(
        'pdf_document',
        preservedFilename || 'uploaded_document.pdf',
        'application/pdf',
        buffer
      );
    } else if (inspectedText.trim()) {
      aiRes = await analyzeTextWithGemini(
        'document_text',
        preservedFilename || 'uploaded_document',
        inspectedText
      );
    }

    if (aiRes.extractedText && !inspectedText) {
      inspectedText = aiRes.extractedText;
    }
    if (aiRes.extractedUrls?.length) {
      extractedUrls = Array.from(new Set([...extractedUrls, ...aiRes.extractedUrls]));
    }
  } else if (mode === 'qr' && qrText) {
    extractedUrls = extractUrlsFromText(qrText);
    aiRes = await analyzeTextWithGemini('message', 'QR Payload', qrText);
  } else {
    throw new Error('No file or QR payload provided.');
  }

  // Run message/content heuristics on extracted text + QR payload
  const combinedText = `${inspectedText}\n${qrText}`.trim();
  const msgHeuristics = combinedText ? analyzeMessageHeuristics(combinedText) : null;
  if (msgHeuristics) {
    fileEvidence.push(...msgHeuristics.evidence);
    extractedUrls = Array.from(new Set([...extractedUrls, ...msgHeuristics.extractedUrls]));
  }

  // Check KHQR / payment strings in QR mode
  if (mode === 'qr' && qrText) {
    if (/^000201/.test(qrText) && !/^https?:\/\//i.test(qrText)) {
      fileEvidence.push({
        id: 'qr_emv_khqr_payment',
        category: 'technical',
        severity: 'info',
        weight: 5,
        descriptionEn: 'Decoded EMVCo / KHQR payment payload. Verify recipient merchant name and amount in your banking app before confirming transfer.',
        descriptionKm: 'បានអានទិន្នន័យទូទាត់ EMVCo / KHQR។ សូមផ្ទៀងផ្ទាត់ឈ្មោះម្ចាស់ហាង និងចំនួនទឹកប្រាក់ក្នុងកម្មវិធីធនាគារមុនពេលបញ្ជាក់ផ្ទេរប្រាក់។',
      });
    }
  }

  // Threat intel check on first extracted URL if valid
  let threatIntel: ThreatIntelResult[] = [];
  if (extractedUrls.length > 0) {
    const check = validateSafeHttpUrl(extractedUrls[0]);
    if (check.valid && check.normalizedUrl && check.parsed) {
      fileEvidence.push(...analyzeUrlHeuristics(check.parsed));
      threatIntel = await runThreatIntelligenceChecks(check.normalizedUrl);
    }
  }

  const aiIndicators: EvidenceItem[] = aiRes.available
    ? aiRes.indicators.map((ind, idx) => ({
        id: `ai_file_ind_${idx}`,
        category: 'ai_analysis',
        severity: ind.severity,
        weight: 0,
        descriptionEn: `AI forensic note: ${ind.descriptionEn}`,
        descriptionKm: `កំណត់សម្គាល់ AI៖ ${ind.descriptionKm}`,
      }))
    : [];

  const hasRealContentInspection =
    mode === 'image'
      ? Boolean(aiRes.available || qrText)
      : mode === 'qr'
        ? Boolean(qrText)
        : Boolean(aiRes.available || inspectedText.trim().length > 0 || fileEvidence.length > 0);

  if (!aiRes.available) {
    fileEvidence.push({
      id: 'ai_service_unavailable_notice',
      category: 'limitation',
      severity: 'info',
      weight: 0,
      descriptionEn: aiRes.summaryEn || 'AI forensic analysis was unavailable for this file.',
      descriptionKm: aiRes.summaryKm || 'ការវិភាគ AI មិនអាចប្រើបានសម្រាប់ឯកសារនេះទេ។',
    });
  }

  const scoring = calculateEvidenceRiskScore({
    evidence: [...fileEvidence, ...aiIndicators],
    threatIntel,
    hasSufficientInspectionData: hasRealContentInspection,
    aiConfidenceRisk: aiRes.available ? aiRes.riskContribution : 0,
    aiVerdictNoteEn: aiRes.summaryEn,
    aiVerdictNoteKm: aiRes.summaryKm,
  });

  const recs = buildRecommendations(scoring.riskScore, scoring.detectionStatus);

  const limitationsEn = !hasRealContentInspection
    ? 'No visual OCR or AI forensic service was able to complete inspection of this file. Do not treat this result as a clean verification.'
    : !aiRes.available
      ? 'Local static file & signature inspection ran in memory without executing macros/scripts; AI forensic analysis was unavailable.'
      : 'File was inspected strictly in isolated memory without executing macros or scripts. Visual or textual inspection alone cannot cryptographically verify issuer authenticity.';
  const limitationsKm = !hasRealContentInspection
    ? 'មិនមានសេវា OCR ឬការវិភាគ AI អាចបញ្ចប់ការត្រួតពិនិត្យឯកសារនេះបានទេ។ សូមកុំចាត់ទុកលទ្ធផលនេះថាជាការបញ្ជាក់សុវត្ថិភាពឡើយ។'
    : !aiRes.available
      ? 'ការត្រួតពិនិត្យហត្ថលេខាឯកសារក្នុងអង្គចងចាំត្រូវបានធ្វើឡើងដោយមិនដំណើរការ Macro/Script; ការវិភាគ AI មិនអាចប្រើបានទេ។'
      : 'ឯកសារត្រូវបានត្រួតពិនិត្យក្នុងអង្គចងចាំដាច់ដោយឡែកដោយមិនដំណើរការ Macro ឬ Script ទេ។ ការត្រួតពិនិត្យអត្ថបទ ឬរូបភាពតែមួយមុខមិនអាចបញ្ជាក់ភាពត្រឹមត្រូវផ្លូវការពីស្ថាប័នចេញបាន 100% ឡើយ។';

  return {
    scanId,
    scanType: mode,
    target: preservedFilename || (qrText ? qrText.slice(0, 80) : 'Uploaded file'),
    detectionStatus: scoring.detectionStatus,
    riskScore: scoring.riskScore,
    riskLevel: scoring.riskLevel,
    evidence: scoring.deduplicatedEvidence,
    threatIntel,
    scoreBreakdown: scoring.scoreBreakdown,
    scoreExplanationEn: scoring.scoreExplanationEn,
    scoreExplanationKm: scoring.scoreExplanationKm,
    recommendationEn: recs.en,
    recommendationKm: recs.km,
    limitationsEn,
    limitationsKm,
    aiSummaryEn: aiRes.summaryEn || undefined,
    aiSummaryKm: aiRes.summaryKm || undefined,
    extractedUrls,
    extractedTextPreview: combinedText ? combinedText.slice(0, 600) : undefined,
    qrPayload: qrText || undefined,
    fileInfo:
      buffer.length > 0 && preservedFilename && internalFileId
        ? {
            originalFilename: preservedFilename,
            internalFileId,
            fileSizeBytes: buffer.length,
            mimeType: detectedMimeType,
          }
        : undefined,
    scannedAt: new Date().toISOString(),
    documentDeleted: true, // Immediately discarded from server memory
  };
}
