export interface HealthResponse {
  status: string;
  service?: string;
  version?: string;
}

export interface UrlEvidenceItem {
  id: string;
  type: string;
  title: string;
  description: string;
  severity: "info" | "low" | "medium" | "high";
  source: string;
}

export interface UrlFeatures {
  url_length: number;
  hostname_length: number;
  path_length: number;
  query_length: number;
  has_query: boolean;
  has_fragment: boolean;
  dot_count: number;
  hyphen_count: number;
  digit_count: number;
  label_count: number;
  subdomain_count: number;
  tld: string | null;
  effective_tld: string | null;
  registered_domain: string | null;
  is_ip: boolean;
  is_idn: boolean;
  has_punycode: boolean;
  has_suspicious_tld: boolean;
  url_entropy: number;
  hostname_entropy: number;
  path_entropy: number;
}

export interface UrlAnalysisResponse {
  scan_id: string;
  scan_type: string;
  normalized_url: string;
  hostname: string;
  features: UrlFeatures;
  risk_score: number | null;
  risk_level: string;
  classification: string;
  evidence: UrlEvidenceItem[];
  recommendations: string[];
  limitations: string[];
}

export interface MessageFeatures {
  urgency_detected: boolean;
  credential_request_detected: boolean;
  financial_request_detected: boolean;
  suspicious_phrases: string[];
  embedded_urls: string[];
}

export interface MessageAnalysisResponse {
  model_prediction: string | null;
  model_confidence: number | null;
  phishing_probability?: number | null;
  model_available?: boolean;
  features: MessageFeatures;
  evidence: UrlEvidenceItem[];
  model_version: string;
}

export interface ReportEvidenceItem {
  id: string;
  source: "url" | "message" | "brand" | "qr" | "screenshot" | "virustotal" | "osint";
  category: string;
  detail: string;
  weight: number;
  indicator_only: boolean;
}

export interface AttackGraphNode {
  id: string;
  type: string;
  label: string;
  evidence_ids: string[];
  metadata: Record<string, unknown>;
}

export interface AttackGraphEdge {
  id: string;
  source: string;
  target: string;
  relation: string;
  evidence_ids: string[];
}

export interface AttackGraph {
  nodes: AttackGraphNode[];
  edges: AttackGraphEdge[];
}

export interface AttackerIntentHypothesis {
  primary_objective: string;
  supporting_evidence_ids: string[];
  label: "hypothesis_not_proof";
  disclaimer: string;
}

export interface ThreatExplanation {
  headline: string;
  narrative: string;
  attacker_intent_hypothesis: string;
  recommended_action: string;
  confidence_note: string;
  generation_mode: string;
}

export interface OsintObservation {
  provider: string;
  indicator: string;
  value: unknown;
  source: string;
  observation_timestamp: string;
  status: "matched" | "no_match" | "unavailable" | "error" | "unknown";
  confidence: number;
  limitations: string[];
}

export interface PhishingDNAReport {
  incident_id: string;
  executive_summary: string;
  risk_score: number;
  severity: "low" | "medium" | "high" | "critical";
  confidence_score: number;
  confidence_level: "low" | "medium" | "high";
  evidence_quality: "low" | "medium" | "high";
  threat_classification: string;
  model_probabilities: Record<string, number | null>;
  suspected_brand: string | null;
  evidence: ReportEvidenceItem[];
  attack_graph: AttackGraph;
  attacker_intent: AttackerIntentHypothesis;
  explanation: ThreatExplanation;
  osint_findings: OsintObservation[];
  recommended_actions: string[];
  limitations: string[];
  source_provenance: string[];
  external_reputation_status: string;
}

export interface QrAnalysisResponse {
  image_format: string;
  payload_type: "url" | "text";
  decoded_payload: string;
  report: PhishingDNAReport;
}

export interface ScreenshotAnalysisResponse {
  image_format: string;
  phash_hex: string;
  ocr_status: string;
  extracted_urls: string[];
  report: PhishingDNAReport;
}

export interface InvestigateRequest {
  url?: string;
  message?: string;
  visible_text?: string;
  qr_payload?: string;
  ocr_text?: string;
}

export interface HistoryItem {
  scan_id: string;
  incident_id: string | null;
  scan_type: string;
  source_channel: string;
  risk_score: number | null;
  severity: string | null;
  threat_classification: string | null;
  created_at: string;
}

export interface HistoryResponse {
  items: HistoryItem[];
  count: number;
}

export interface DashboardSummary {
  total_scans: number;
  threats_detected: number;
  risk_distribution: {
    low: number;
    medium: number;
    high: number;
    critical: number;
  };
  recent_activity: Array<{
    scan_id: string;
    incident_id: string | null;
    risk_score: number | null;
    severity: string | null;
    threat_classification: string | null;
    created_at: string;
  }>;
}
