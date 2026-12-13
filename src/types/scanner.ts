export type HeuristicStatus = 'pass' | 'warn' | 'fail';

export interface HeuristicCheckItem {
  id: string;
  label: string;
  status: HeuristicStatus;
  value: string;
  detail: string;
}

export interface Layer1Result {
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
}

export interface ScanRecord {
  id: string;
  timestamp: string;
  url: string;
  message: string;
  layer1: Layer1Result;
  layer2: Layer2Result;
}

export interface SamplePreset {
  id: string;
  label: string;
  category: string;
  url: string;
  message: string;
  tone: 'danger' | 'warn' | 'safe';
}
