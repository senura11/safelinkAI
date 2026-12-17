export type HeuristicStatus = 'pass' | 'warn' | 'fail';

export interface HeuristicCheckItem {
  id: string;
  label: string;
  status: HeuristicStatus;
  value: string;
  detail: string;
}

export type DomainAgeRiskLevel = 'CRITICAL' | 'WARNING' | 'TRUSTED' | 'UNAVAILABLE';

export interface DomainAgeResult {
  domain: string;
  status: DomainAgeRiskLevel;
  badgeLabel: string;
  ageDays: number | null;
  formattedAge: string;
  registeredDate: string | null;
  summaryForAi: string;
  sinhalaNote: string;
  unavailableReason?: string;
}

export type ScanInputMode = 'url' | 'text' | 'screenshot' | 'qr';

export interface Layer1Result {
  inputMode?: ScanInputMode;
  normalizedUrl: string;
  defangedUrl: string;
  protocol: string;
  hostname: string;
  tld: string;
  subdomainCount: number;
  hasRawIp: boolean;
  hasAtSymbol: boolean;
  isSuspiciousTld: boolean;
  isUrlShortener: boolean;
  isHttpOnly: boolean;
  hasExcessiveSubdomains: boolean;
  checks: HeuristicCheckItem[];
  flagsTriggered: string[];
  isScreenshotOnly?: boolean;
  isTextOnly?: boolean;
  domainAge?: DomainAgeResult;
}

export interface RedirectHop {
  url: string;
  defangedUrl: string;
  statusCode: number;
}

export interface RedirectTraceResult {
  initialUrl: string;
  finalUrl: string;
  defangedFinalUrl: string;
  redirected: boolean;
  hops: RedirectHop[];
  note?: string;
  blockedReason?: string;
}

export type VerdictLevel = 'SAFE' | 'SUSPICIOUS' | 'HIGH RISK / PHISHING';

export interface Layer2Result {
  riskScore: number;
  verdict: VerdictLevel;
  scamCategory: string;
  redFlags: string[];
  explanationEn: string;
  adviceEn: string;
  explanationSi: string;
  adviceSi: string;
  whatsappWarning: string;
  extractedText?: string;
  extractedUrl?: string;
  redirectTrace?: RedirectTraceResult;
  domainAge?: DomainAgeResult;
  analysisEngine?: string;
  fallbackReason?: string;
}

export interface ScanRecord {
  id: string;
  timestamp: string;
  url: string;
  message: string;
  screenshotName?: string;
  layer1: Layer1Result;
  layer2: Layer2Result;
}

export interface SamplePreset {
  id: string;
  label: string;
  category: string;
  mode: 'url' | 'text';
  url: string;
  message: string;
  tone: 'danger' | 'warn' | 'safe';
}
