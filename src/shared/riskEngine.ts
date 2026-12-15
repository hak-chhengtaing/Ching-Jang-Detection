import type {
  DetectionStatus,
  EvidenceItem,
  RiskLevel,
  ThreatIntelResult,
} from './types';

export interface RiskCalculationInput {
  evidence: EvidenceItem[];
  threatIntel: ThreatIntelResult[];
  hasSufficientInspectionData: boolean;
  aiConfidenceRisk?: number | null; // Optional bounded AI signal (0..25 max weight)
  aiVerdictNoteEn?: string;
  aiVerdictNoteKm?: string;
}

export interface RiskCalculationResult {
  riskScore: number;
  riskLevel: RiskLevel;
  detectionStatus: DetectionStatus;
  deduplicatedEvidence: EvidenceItem[];
  scoreBreakdown: {
    threatIntelPoints: number;
    technicalPoints: number;
    contentPoints: number;
    aiPoints: number;
    totalBeforeCap: number;
  };
  scoreExplanationEn: string;
  scoreExplanationKm: string;
  hasConflictingIntel: boolean;
}

export function mapScoreToRiskLevel(score: number): RiskLevel {
  if (score <= 20) return 'LOW';
  if (score <= 40) return 'POTENTIALLY_SUSPICIOUS';
  if (score <= 60) return 'MEDIUM';
  if (score <= 80) return 'HIGH';
  return 'CRITICAL';
}

export function calculateEvidenceRiskScore(
  input: RiskCalculationInput
): RiskCalculationResult {
  // 1. Deduplicate evidence by id (prevents double-counting)
  const evidenceMap = new Map<string, EvidenceItem>();
  for (const item of input.evidence) {
    const existing = evidenceMap.get(item.id);
    if (!existing || item.weight > existing.weight) {
      evidenceMap.set(item.id, item);
    }
  }

  // 2. Evaluate Threat Intelligence results
  const maliciousSources = input.threatIntel.filter((t) => t.verdict === 'malicious');
  const suspiciousSources = input.threatIntel.filter((t) => t.verdict === 'suspicious');
  const cleanSources = input.threatIntel.filter((t) => t.verdict === 'clean');
  const checkedSources = input.threatIntel.filter(
    (t) => t.verdict === 'malicious' || t.verdict === 'suspicious' || t.verdict === 'clean'
  );

  const hasConflictingIntel =
    (maliciousSources.length > 0 || suspiciousSources.length > 0) &&
    cleanSources.length > 0;

  let threatIntelPoints = 0;
  if (maliciousSources.length >= 2) {
    threatIntelPoints = 85;
    evidenceMap.set('ti_multi_malicious', {
      id: 'ti_multi_malicious',
      category: 'threat_intel',
      severity: 'high',
      weight: 85,
      descriptionEn: `Confirmed malicious by ${maliciousSources.length} threat intelligence sources (${maliciousSources.map((s) => s.source).join(', ')}).`,
      descriptionKm: `ត្រូវបានបញ្ជាក់ថាមានគ្រោះថ្នាក់ដោយប្រភពចារកម្មគំរាមកំហែងចំនួន ${maliciousSources.length} (${maliciousSources.map((s) => s.source).join(', ')})។`,
    });
  } else if (maliciousSources.length === 1) {
    threatIntelPoints = 68;
    evidenceMap.set('ti_single_malicious', {
      id: 'ti_single_malicious',
      category: 'threat_intel',
      severity: 'high',
      weight: 68,
      descriptionEn: `Flagged as malicious by ${maliciousSources[0].source}: ${maliciousSources[0].details}.`,
      descriptionKm: `ត្រូវបានរកឃើញថាមានគ្រោះថ្នាក់ដោយ ${maliciousSources[0].source}៖ ${maliciousSources[0].details}។`,
    });
  } else if (suspiciousSources.length > 0) {
    threatIntelPoints = Math.min(45, suspiciousSources.length * 25);
    evidenceMap.set('ti_suspicious', {
      id: 'ti_suspicious',
      category: 'threat_intel',
      severity: 'medium',
      weight: threatIntelPoints,
      descriptionEn: `Flagged as suspicious by ${suspiciousSources.map((s) => s.source).join(', ')}.`,
      descriptionKm: `ត្រូវបានសម្គាល់ថាគួរឱ្យសង្ស័យដោយ ${suspiciousSources.map((s) => s.source).join(', ')}។`,
    });
  }

  if (hasConflictingIntel) {
    evidenceMap.set('ti_conflict_notice', {
      id: 'ti_conflict_notice',
      category: 'limitation',
      severity: 'info',
      weight: 0,
      descriptionEn: `Conflicting intelligence: flagged by ${[...maliciousSources, ...suspiciousSources].map((s) => s.source).join(', ')}, while ${cleanSources.map((s) => s.source).join(', ')} reported no match.`,
      descriptionKm: `លទ្ធផលមិនស្របគ្នា៖ ${[...maliciousSources, ...suspiciousSources].map((s) => s.source).join(', ')} បានរាយការណ៍ថាមានបញ្ហា ខណៈ ${cleanSources.map((s) => s.source).join(', ')} មិនទាន់រកឃើញកំណត់ត្រាទេ។`,
    });
  }

  // 3. Tally deduplicated technical & content evidence
  let technicalPoints = 0;
  let contentPoints = 0;
  for (const item of evidenceMap.values()) {
    if (item.category === 'technical') technicalPoints += item.weight;
    if (item.category === 'content') contentPoints += item.weight;
  }

  // Cap heuristic categories so weak indicators alone don't falsely hit "confirmed malicious" 100
  technicalPoints = Math.min(technicalPoints, 65);
  contentPoints = Math.min(contentPoints, 65);

  // 4. Bounded AI contribution (cannot substitute for verified threat intel)
  let aiPoints = 0;
  if (typeof input.aiConfidenceRisk === 'number' && !Number.isNaN(input.aiConfidenceRisk)) {
    aiPoints = Math.max(0, Math.min(25, Math.round(input.aiConfidenceRisk)));
    if (aiPoints >= 10 && input.aiVerdictNoteEn && input.aiVerdictNoteKm) {
      evidenceMap.set('ai_risk_signal', {
        id: 'ai_risk_signal',
        category: 'ai_analysis',
        severity: aiPoints >= 18 ? 'medium' : 'low',
        weight: aiPoints,
        descriptionEn: input.aiVerdictNoteEn,
        descriptionKm: input.aiVerdictNoteKm,
      });
    }
  }

  const totalBeforeCap = threatIntelPoints + technicalPoints + contentPoints + aiPoints;
  const riskScore = Math.max(0, Math.min(100, totalBeforeCap));

  // 5. Determine Detection Status & Risk Level strictly by evidence rules
  const substantiveEvidenceCount = Array.from(evidenceMap.values()).filter(
    (e) => e.category !== 'limitation'
  ).length;

  const insufficientData =
    !input.hasSufficientInspectionData &&
    checkedSources.length === 0 &&
    substantiveEvidenceCount === 0;

  let detectionStatus: DetectionStatus;
  let riskLevel: RiskLevel;

  if (insufficientData) {
    detectionStatus = 'INCONCLUSIVE';
    riskLevel = 'INCONCLUSIVE';
  } else if (maliciousSources.length > 0) {
    detectionStatus = 'CONFIRMED_MALICIOUS';
    riskLevel = mapScoreToRiskLevel(Math.max(riskScore, 65));
  } else if (riskScore >= 21 || suspiciousSources.length > 0) {
    detectionStatus = 'SUSPICIOUS';
    riskLevel = mapScoreToRiskLevel(riskScore);
  } else if (checkedSources.length === 0 && !input.hasSufficientInspectionData) {
    detectionStatus = 'UNKNOWN';
    riskLevel = 'INCONCLUSIVE';
  } else {
    detectionStatus = 'NO_THREAT_DETECTED';
    riskLevel = mapScoreToRiskLevel(riskScore);
  }

  const deduplicatedEvidence = Array.from(evidenceMap.values());

  const scoreExplanationEn = insufficientData
    ? 'Inconclusive: Threat intelligence databases could not verify this target and insufficient inspection data was available.'
    : `Score ${riskScore}/100 = Threat Intel (${threatIntelPoints}) + Technical Indicators (${technicalPoints}) + Content/Social Indicators (${contentPoints}) + AI Context (${aiPoints}).`;

  const scoreExplanationKm = insufficientData
    ? 'មិនអាចសន្និដ្ឋានបាន៖ មូលដ្ឋានទិន្នន័យគំរាមកំហែងមិនអាចផ្ទៀងផ្ទាត់គោលដៅនេះបានទេ ហើយទិន្នន័យត្រួតពិនិត្យមិនគ្រប់គ្រាន់។'
    : `ពិន្ទុ ${riskScore}/100 = ចារកម្មគំរាមកំហែង (${threatIntelPoints}) + សញ្ញាបច្ចេកទេស (${technicalPoints}) + សញ្ញាខ្លឹមសារ (${contentPoints}) + ការវិភាគ AI (${aiPoints})។`;

  return {
    riskScore,
    riskLevel,
    detectionStatus,
    deduplicatedEvidence,
    scoreBreakdown: {
      threatIntelPoints,
      technicalPoints,
      contentPoints,
      aiPoints,
      totalBeforeCap,
    },
    scoreExplanationEn,
    scoreExplanationKm,
    hasConflictingIntel,
  };
}
