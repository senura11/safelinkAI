import React, { useEffect, useState } from 'react';
import {
  AlertOctagon,
  ArrowRight,
  Calendar,
  Check,
  ChevronDown,
  ChevronUp,
  Copy,
  FileDown,
  Globe,
  Image as ImageIcon,
  Loader2,
  Lock,
  LockOpen,
  MessageSquareWarning,
  Route,
  ShieldAlert,
  ShieldCheck,
  TriangleAlert,
} from 'lucide-react';
import type {
  DomainAgeRiskLevel,
  HeuristicStatus,
  Layer1Result,
  Layer2Result,
  VerdictLevel,
} from '../types/scanner';
import { defangUrl } from '../utils/heuristics';
import { downloadSecurityReportPdf } from '../utils/pdfReport';

interface ResultsDashboardProps {
  layer1: Layer1Result;
  layer2: Layer2Result | null;
  isLoadingLayer2: boolean;
  scannedAt?: string;
  screenshotName?: string;
}

function getVerdictTheme(verdict: VerdictLevel) {
  if (verdict === 'SAFE') {
    return {
      text: 'text-emerald-400',
      border: 'border-emerald-500/40',
      bg: 'bg-emerald-500/10',
      stroke: '#10b981',
      icon: ShieldCheck,
      summaryLabel: 'Low Risk Verified',
    };
  }
  if (verdict === 'SUSPICIOUS') {
    return {
      text: 'text-amber-400',
      border: 'border-amber-500/40',
      bg: 'bg-amber-500/10',
      stroke: '#f59e0b',
      icon: TriangleAlert,
      summaryLabel: 'Proceed With Caution',
    };
  }
  return {
    text: 'text-red-400',
    border: 'border-red-500/40',
    bg: 'bg-red-500/10',
    stroke: '#ef4444',
    icon: ShieldAlert,
    summaryLabel: 'Dangerous Phishing Threat',
  };
}

function getHeuristicBadge(status: HeuristicStatus) {
  if (status === 'pass') {
    return { label: 'PASS', cls: 'text-emerald-400', icon: ShieldCheck };
  }
  if (status === 'warn') {
    return { label: 'WARN', cls: 'text-amber-400', icon: TriangleAlert };
  }
  return { label: 'FAIL', cls: 'text-red-400', icon: AlertOctagon };
}

function getDomainAgeTheme(status: DomainAgeRiskLevel) {
  if (status === 'CRITICAL') {
    return {
      cardBorder: 'border-red-500/45',
      badgeCls: 'border-red-500/50 bg-red-500/15 text-red-300',
      valueCls: 'text-red-300',
      iconCls: 'text-red-400',
      Icon: ShieldAlert,
    };
  }
  if (status === 'WARNING') {
    return {
      cardBorder: 'border-amber-500/40',
      badgeCls: 'border-amber-500/45 bg-amber-500/15 text-amber-300',
      valueCls: 'text-amber-300',
      iconCls: 'text-amber-400',
      Icon: TriangleAlert,
    };
  }
  if (status === 'TRUSTED') {
    return {
      cardBorder: 'border-emerald-500/35',
      badgeCls: 'border-emerald-500/45 bg-emerald-500/15 text-emerald-300',
      valueCls: 'text-emerald-300',
      iconCls: 'text-emerald-400',
      Icon: ShieldCheck,
    };
  }
  return {
    cardBorder: 'border-emerald-500/20',
    badgeCls: 'border-neutral-700 bg-neutral-900/90 text-neutral-300',
    valueCls: 'text-neutral-200',
    iconCls: 'text-neutral-400',
    Icon: Calendar,
  };
}

export function ResultsDashboard({
  layer1,
  layer2,
  isLoadingLayer2,
  scannedAt,
  screenshotName,
}: ResultsDashboardProps) {
  const [techExpanded, setTechExpanded] = useState(false);
  const [copiedDefanged, setCopiedDefanged] = useState(false);
  const [copiedWhatsapp, setCopiedWhatsapp] = useState(false);
  const [showWhatsappPreview, setShowWhatsappPreview] = useState(false);
  const [isGeneratingPdf, setIsGeneratingPdf] = useState(false);
  const [pdfError, setPdfError] = useState<string | null>(null);

  useEffect(() => {
    if (layer2?.redirectTrace?.redirected || layer2?.redirectTrace?.blockedReason) {
      setTechExpanded(true);
    }
  }, [layer2]);

  const handleCopy = async (text: string, type: 'defanged' | 'whatsapp') => {
    try {
      await navigator.clipboard.writeText(text);
      if (type === 'defanged') {
        setCopiedDefanged(true);
        setTimeout(() => setCopiedDefanged(false), 2000);
      } else {
        setCopiedWhatsapp(true);
        setTimeout(() => setCopiedWhatsapp(false), 2000);
      }
    } catch {
      const textarea = document.createElement('textarea');
      textarea.value = text;
      textarea.style.position = 'fixed';
      textarea.style.opacity = '0';
      document.body.appendChild(textarea);
      textarea.select();
      document.execCommand('copy');
      document.body.removeChild(textarea);
      if (type === 'defanged') {
        setCopiedDefanged(true);
        setTimeout(() => setCopiedDefanged(false), 2000);
      } else {
        setCopiedWhatsapp(true);
        setTimeout(() => setCopiedWhatsapp(false), 2000);
      }
    }
  };

  const handleDownloadPdf = async () => {
    if (!layer2 || isGeneratingPdf) return;
    setPdfError(null);
    setIsGeneratingPdf(true);
    try {
      await downloadSecurityReportPdf({
        layer1,
        layer2,
        scannedAt,
        screenshotName,
      });
    } catch (err) {
      setPdfError(err instanceof Error ? err.message : 'Unable to generate PDF report.');
    } finally {
      setIsGeneratingPdf(false);
    }
  };

  const flaggedCount = layer1.checks.filter((c) => c.status !== 'pass').length;

  const score = layer2?.riskScore ?? 0;
  const radius = 48;
  const circumference = 2 * Math.PI * radius;
  const strokeOffset = circumference - (score / 100) * circumference;

  const theme = layer2 ? getVerdictTheme(layer2.verdict) : null;
  const VerdictIcon = theme?.icon ?? ShieldCheck;

  const defangedCopyTarget = layer1.isScreenshotOnly
    ? layer2?.extractedUrl
      ? defangUrl(layer2.extractedUrl)
      : layer1.defangedUrl
    : layer1.defangedUrl;

  const hasCopyableUrl = Boolean(
    (!layer1.isScreenshotOnly && !layer1.isTextOnly) || layer2?.extractedUrl
  );

  const whatsappText =
    layer2?.whatsappWarning ||
    `Security Alert (${layer2?.verdict ?? 'WARNING'}): Do not open ${defangedCopyTarget}. Risk score: ${score}/100.`;

  const redirectTrace = layer2?.redirectTrace;
  const hasExtractedContent = Boolean(layer2?.extractedText || layer2?.extractedUrl);

  return (
    <section aria-label="Scan Results Dashboard" className="space-y-6">
      {/* Primary Verdict + Risk Gauge Card */}
      <div className="rounded-xl border border-emerald-500/25 bg-[#0d0d0d]/85 backdrop-blur-sm p-4 sm:p-6 md:p-8">
        {isLoadingLayer2 || !layer2 ? (
          <div className="flex flex-col gap-5 sm:gap-6 md:flex-row md:items-center md:justify-between">
            <div className="flex min-w-0 flex-col gap-4 sm:flex-row sm:items-center sm:gap-6">
              <div className="h-24 w-24 shrink-0 animate-pulse rounded-full border-4 border-emerald-500/25 bg-[#050505]/80 sm:h-28 sm:w-28" />
              <div className="min-w-0 flex-1 space-y-3">
                <div className="h-4 w-36 max-w-full animate-pulse rounded bg-neutral-800" />
                <div className="h-7 w-64 max-w-full animate-pulse rounded bg-neutral-800" />
                <div className="h-4 w-72 max-w-full animate-pulse rounded bg-neutral-900" />
              </div>
            </div>
            <div className="text-sm leading-relaxed text-emerald-300">
              {layer1.isScreenshotOnly
                ? 'Inspecting uploaded screenshot with Multimodal AI Vision & tracing any links...'
                : layer1.isTextOnly
                  ? `Message heuristics complete (${flaggedCount} signal${flaggedCount === 1 ? '' : 's'} flagged). Running AI social-engineering analysis...`
                  : `Layer 1 heuristics complete (${flaggedCount} signal${flaggedCount === 1 ? '' : 's'} flagged). Tracing redirects & running AI threat analysis...`}
            </div>
          </div>
        ) : (
          <div className="flex flex-col gap-6 lg:flex-row lg:items-center lg:justify-between">
            {/* Score Gauge + Verdict */}
            <div className="flex flex-col gap-6 sm:flex-row sm:items-center">
              <div className="relative flex h-32 w-32 shrink-0 items-center justify-center">
                <svg className="h-32 w-32 -rotate-90" viewBox="0 0 120 120" aria-hidden="true">
                  <circle
                    cx="60"
                    cy="60"
                    r={radius}
                    fill="none"
                    stroke="currentColor"
                    strokeWidth="9"
                    className="text-neutral-900"
                  />
                  <circle
                    cx="60"
                    cy="60"
                    r={radius}
                    fill="none"
                    stroke={theme?.stroke}
                    strokeWidth="9"
                    strokeLinecap="round"
                    strokeDasharray={circumference}
                    strokeDashoffset={strokeOffset}
                    className="transition-all duration-500 ease-out"
                  />
                </svg>
                <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
                  <span className={`font-mono text-3xl font-bold tabular-nums ${theme?.text}`}>
                    {score}
                  </span>
                  <span className="text-[11px] font-medium text-neutral-400">of 100</span>
                </div>
              </div>

              <div className="min-w-0 space-y-2">
                <div className="flex flex-wrap items-center gap-2 text-xs text-neutral-400">
                  <span>{layer2.scamCategory}</span>
                  <span aria-hidden="true">·</span>
                  <span>{theme?.summaryLabel}</span>
                  {layer2.analysisEngine && (
                    <>
                      <span aria-hidden="true">·</span>
                      <span className="font-mono text-neutral-300">{layer2.analysisEngine}</span>
                    </>
                  )}
                  {scannedAt && (
                    <>
                      <span aria-hidden="true">·</span>
                      <span className="font-mono tabular-nums">
                        {new Date(scannedAt).toLocaleTimeString([], {
                          hour: '2-digit',
                          minute: '2-digit',
                        })}
                      </span>
                    </>
                  )}
                </div>

                <div className="flex items-center gap-2.5">
                  <VerdictIcon className={`h-6 w-6 shrink-0 ${theme?.text}`} aria-hidden="true" />
                  <h2 className={`font-display text-2xl font-bold tracking-tight ${theme?.text}`}>
                    {layer2.verdict}
                  </h2>
                </div>

                <p className="break-all font-mono text-xs text-neutral-300">
                  Defanged target: <span className="text-emerald-300">{defangedCopyTarget}</span>
                </p>

                {redirectTrace?.redirected && (
                  <p className="break-all font-mono text-xs text-amber-300">
                    Unmasked destination:{' '}
                    <span className="text-amber-200">{redirectTrace.defangedFinalUrl}</span>
                  </p>
                )}
              </div>
            </div>

            {/* Safe Sharing & Official PDF Report Utilities */}
            <div className="flex flex-wrap items-center gap-2.5 lg:justify-end">
              <button
                type="button"
                onClick={handleDownloadPdf}
                disabled={isGeneratingPdf}
                className="inline-flex items-center gap-2 rounded-lg border border-emerald-400/50 bg-emerald-500/15 px-3.5 py-2.5 text-xs font-semibold text-emerald-300 transition-colors hover:border-emerald-400 hover:bg-emerald-500/25 disabled:opacity-60 whitespace-nowrap shrink-0"
              >
                {isGeneratingPdf ? (
                  <>
                    <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                    <span>Building PDF...</span>
                  </>
                ) : (
                  <>
                    <FileDown className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Download PDF Report</span>
                  </>
                )}
              </button>

              {hasCopyableUrl && (
                <button
                  type="button"
                  onClick={() => handleCopy(defangedCopyTarget, 'defanged')}
                  className="inline-flex items-center gap-2 rounded-lg border border-emerald-500/25 bg-[#050505]/90 px-3.5 py-2.5 text-xs font-medium text-neutral-200 transition-colors hover:border-emerald-400/60 hover:bg-[#141414] whitespace-nowrap shrink-0"
                >
                  {copiedDefanged ? (
                    <>
                      <Check className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
                      <span className="text-emerald-300">Copied Defanged URL</span>
                    </>
                  ) : (
                    <>
                      <Copy className="h-3.5 w-3.5 text-cyan-400" aria-hidden="true" />
                      <span>Copy Defanged URL</span>
                    </>
                  )}
                </button>
              )}

              <button
                type="button"
                onClick={() => handleCopy(whatsappText, 'whatsapp')}
                className="inline-flex items-center gap-2 rounded-lg border border-emerald-500/25 bg-[#050505]/90 px-3.5 py-2.5 text-xs font-medium text-neutral-200 transition-colors hover:border-emerald-400/60 hover:bg-[#141414] whitespace-nowrap shrink-0"
              >
                {copiedWhatsapp ? (
                  <>
                    <Check className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
                    <span className="text-emerald-300">Copied WhatsApp Alert</span>
                  </>
                ) : (
                  <>
                    <MessageSquareWarning className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
                    <span>Copy WhatsApp Warning</span>
                  </>
                )}
              </button>

              <button
                type="button"
                onClick={() => setShowWhatsappPreview((prev) => !prev)}
                className="text-xs font-medium text-neutral-400 underline-offset-4 hover:text-emerald-300 hover:underline whitespace-nowrap shrink-0"
              >
                {showWhatsappPreview ? 'Hide Alert Draft' : 'Preview Alert'}
              </button>
            </div>
          </div>
        )}

        {pdfError && (
          <p className="mt-3 text-xs text-red-300">{pdfError}</p>
        )}

        {layer2 && !isLoadingLayer2 && showWhatsappPreview && (
          <div className="mt-5 border-t border-emerald-500/20 pt-4">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-medium text-neutral-400">
                WhatsApp Family Warning Draft (Safe Defanged Text)
              </span>
            </div>
            <pre className="mt-2 whitespace-pre-wrap break-words [overflow-wrap:anywhere] rounded-lg border border-emerald-500/15 bg-[#050505]/95 p-3.5 font-sans text-xs leading-relaxed text-neutral-200">
              {whatsappText}
            </pre>
          </div>
        )}
      </div>

      {/* Live RDAP Domain Age & Registration Card */}
      {(layer1.domainAge || (isLoadingLayer2 && !layer1.isScreenshotOnly && !layer1.isTextOnly)) && (
        <div
          aria-label="Domain Age and Registration Checker"
          className={`rounded-xl border bg-[#0d0d0d]/85 backdrop-blur-sm p-4 sm:p-6 ${
            layer1.domainAge
              ? getDomainAgeTheme(layer1.domainAge.status).cardBorder
              : 'border-emerald-500/25'
          }`}
        >
          {!layer1.domainAge ? (
            <div className="flex items-center justify-between gap-3">
              <div className="flex items-center gap-2.5 text-xs font-mono text-emerald-300">
                <Loader2 className="h-4 w-4 animate-spin shrink-0" aria-hidden="true" />
                <span>DOMAIN AGE &amp; WHOIS (LIVE RDAP) · Querying public registry...</span>
              </div>
            </div>
          ) : (
            (() => {
              const ageData = layer1.domainAge;
              const ageTheme = getDomainAgeTheme(ageData.status);
              const AgeIcon = ageTheme.Icon;
              return (
                <div className="space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2.5">
                    <div className="flex min-w-0 items-center gap-2 text-xs font-mono font-semibold tracking-wide text-emerald-400">
                      <Calendar className="h-4 w-4 shrink-0" aria-hidden="true" />
                      <span className="truncate">DOMAIN AGE &amp; WHOIS (LIVE RDAP)</span>
                    </div>

                    <span
                      className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 font-mono text-[11px] font-semibold whitespace-nowrap shrink-0 ${ageTheme.badgeCls}`}
                    >
                      <AgeIcon className={`h-3.5 w-3.5 shrink-0 ${ageTheme.iconCls}`} aria-hidden="true" />
                      <span>{ageData.badgeLabel}</span>
                    </span>
                  </div>

                  <div className="flex flex-col gap-2 rounded-lg border border-emerald-500/15 bg-[#050505]/95 p-3.5 sm:flex-row sm:items-center sm:justify-between">
                    <div className="min-w-0 space-y-1">
                      <p className={`font-display text-lg font-bold tracking-tight ${ageTheme.valueCls}`}>
                        {ageData.formattedAge}
                      </p>
                      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-xs text-neutral-400">
                        <span className="break-all">
                          Domain: <span className="text-neutral-200">{ageData.domain}</span>
                        </span>
                        {ageData.registeredDate && (
                          <span>
                            Registered: <span className="text-neutral-200">{ageData.registeredDate}</span>
                          </span>
                        )}
                      </div>
                    </div>

                    {typeof ageData.ageDays === 'number' && (
                      <div className="shrink-0 font-mono text-xs text-neutral-400 tabular-nums">
                        Exact Age:{' '}
                        <span className={`font-semibold ${ageTheme.valueCls}`}>
                          {ageData.ageDays.toLocaleString()} day{ageData.ageDays === 1 ? '' : 's'}
                        </span>
                      </div>
                    )}
                  </div>

                  <p className="text-xs leading-relaxed text-neutral-300">
                    {ageData.sinhalaNote}
                  </p>
                </div>
              );
            })()
          )}
        </div>
      )}

      {/* Multimodal Screenshot Extraction Summary (when image was scanned) */}
      {layer2 && !isLoadingLayer2 && hasExtractedContent && (
        <div className="rounded-xl border border-cyan-500/30 bg-[#0d0d0d]/85 backdrop-blur-sm p-4 sm:p-6">
          <div className="flex items-center gap-2 text-xs font-semibold text-cyan-300">
            <ImageIcon className="h-4 w-4 shrink-0" aria-hidden="true" />
            <span>Extracted from Scam Screenshot</span>
            {screenshotName && (
              <span className="truncate font-mono font-normal text-neutral-400">
                ({screenshotName})
              </span>
            )}
          </div>

          <div className="mt-3 space-y-3">
            {layer2.extractedUrl && (
              <div className="rounded-lg border border-emerald-500/20 bg-[#050505]/90 px-3.5 py-2.5">
                <p className="text-[11px] font-medium text-neutral-400">
                  Detected Link Inside Image (Defanged for Safety)
                </p>
                <p className="mt-1 break-all font-mono text-xs text-cyan-300">
                  {defangUrl(layer2.extractedUrl)}
                </p>
              </div>
            )}

            {layer2.extractedText && (
              <div className="rounded-lg border border-emerald-500/15 bg-[#050505]/90 px-3.5 py-2.5">
                <p className="text-[11px] font-medium text-neutral-400">
                  Transcribed Message Content
                </p>
                <p className="mt-1 whitespace-pre-wrap break-words [overflow-wrap:anywhere] text-xs leading-relaxed text-neutral-200">
                  {layer2.extractedText}
                </p>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Red Flags & Bilingual Explanations */}
      {layer2 && !isLoadingLayer2 && (
        <>
          {/* Red Flags */}
          <div className="rounded-xl border border-emerald-500/25 bg-[#0d0d0d]/85 backdrop-blur-sm p-4 sm:p-6 md:p-7">
            <h3 className="font-display text-base font-semibold text-neutral-100">
              {layer2.verdict === 'SAFE'
                ? 'Verification Signals & Security Checks'
                : 'Detected Technical & Psychological Red Flags'}
            </h3>
            <ul className="mt-4 grid grid-cols-1 gap-3 md:grid-cols-2">
              {layer2.redFlags.map((flag, idx) => (
                <li
                  key={idx}
                  className="flex min-w-0 items-start gap-3 border-b border-emerald-500/15 pb-3 text-sm leading-relaxed text-neutral-200 last:border-b-0"
                >
                  <span
                    className={`mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full ${
                      layer2.verdict === 'SAFE'
                        ? 'bg-emerald-400'
                        : layer2.verdict === 'SUSPICIOUS'
                          ? 'bg-amber-400'
                          : 'bg-red-400'
                    }`}
                    aria-hidden="true"
                  />
                  <span className="min-w-0 break-words">{flag}</span>
                </li>
              ))}
            </ul>
          </div>

          {/* Bilingual Explanations Side-by-Side (English + Sinhala) */}
          <div
            id="bilingual-guide"
            className="rounded-xl border border-emerald-500/25 bg-[#0d0d0d]/85 backdrop-blur-sm p-4 sm:p-6 md:p-8"
          >
            <div className="grid grid-cols-1 gap-8 lg:grid-cols-2">
              {/* English Column */}
              <div className="flex flex-col justify-between space-y-5">
                <div>
                  <div className="flex items-center gap-2 text-xs font-medium text-cyan-400">
                    <Globe className="h-4 w-4" aria-hidden="true" />
                    <span>English Analysis</span>
                  </div>
                  <h3 className="mt-2 font-display text-lg font-semibold text-neutral-100">
                    What This Means
                  </h3>
                  <p className="mt-2.5 text-sm leading-relaxed text-neutral-200">
                    {layer2.explanationEn}
                  </p>
                </div>

                <div className="border-t border-emerald-500/15 pt-4">
                  <h4 className="text-xs font-semibold tracking-wide text-neutral-300">
                    Recommended Action
                  </h4>
                  <p className="mt-1.5 text-sm leading-relaxed text-neutral-300">
                    {layer2.adviceEn}
                  </p>
                </div>
              </div>

              {/* Sinhala Column */}
              <div className="flex flex-col justify-between space-y-5 border-t border-emerald-500/15 pt-6 lg:border-t-0 lg:border-l lg:pt-0 lg:pl-8">
                <div>
                  <div className="flex items-center gap-2 text-xs font-medium text-emerald-400">
                    <Globe className="h-4 w-4" aria-hidden="true" />
                    <span>සිංහල පැහැදිලි කිරීම (Sinhala)</span>
                  </div>
                  <h3 className="mt-2 font-display text-lg font-semibold text-neutral-100">
                    මෙහි අර්ථය සහ අවදානම
                  </h3>
                  <p className="mt-2.5 text-sm leading-loose text-neutral-200">
                    {layer2.explanationSi}
                  </p>
                </div>

                <div className="border-t border-emerald-500/15 pt-4">
                  <h4 className="text-xs font-semibold text-neutral-300">
                    ආරක්ෂිතව කටයුතු කළ යුතු ආකාරය
                  </h4>
                  <p className="mt-1.5 text-sm leading-loose text-neutral-300">
                    {layer2.adviceSi}
                  </p>
                </div>
              </div>
            </div>
          </div>
        </>
      )}

      {/* Collapsible Layer 1 Technical Breakdown + Redirect Tracer */}
      <div
        id="heuristics"
        className="rounded-xl border border-emerald-500/25 bg-[#0d0d0d]/85 backdrop-blur-sm"
      >
        <button
          type="button"
          onClick={() => setTechExpanded((prev) => !prev)}
          aria-expanded={techExpanded}
          className="flex w-full items-center justify-between gap-4 px-4 py-4 text-left transition-colors hover:bg-[#141414]/70 sm:px-6"
        >
          <div className="flex min-w-0 flex-wrap items-center gap-2 sm:gap-3">
            {layer1.isHttpOnly ? (
              <LockOpen className="h-4 w-4 shrink-0 text-red-400" aria-hidden="true" />
            ) : (
              <Lock className="h-4 w-4 shrink-0 text-emerald-400" aria-hidden="true" />
            )}
            <span className="font-display text-sm font-semibold text-neutral-100">
              Technical Breakdown
            </span>
            <span className="text-xs text-neutral-400">
              {layer1.isTextOnly
                ? 'Layer 1 Message & Social Engineering Heuristics'
                : 'Layer 1 Instant URL Heuristics'}
              {redirectTrace?.redirected ? ' & Redirect Trace' : ''} ·{' '}
              <span
                className={
                  flaggedCount > 0 ? 'font-medium text-amber-300' : 'font-medium text-emerald-300'
                }
              >
                {layer1.isScreenshotOnly
                  ? 'Screenshot Vision Inspection'
                  : flaggedCount > 0
                    ? `${flaggedCount} warning signal${flaggedCount === 1 ? '' : 's'} detected`
                    : layer1.isTextOnly
                      ? 'All 4 message checks passed'
                      : 'All 6 structural checks passed'}
              </span>
            </span>
          </div>
          {techExpanded ? (
            <ChevronUp className="h-4 w-4 shrink-0 text-neutral-400" aria-hidden="true" />
          ) : (
            <ChevronDown className="h-4 w-4 shrink-0 text-neutral-400" aria-hidden="true" />
          )}
        </button>

        {techExpanded && (
          <div className="space-y-5 border-t border-emerald-500/20 px-4 py-5 sm:px-6">
            {/* Redirect Path / Final Destination Box */}
            {redirectTrace && (
              <div
                className={`rounded-lg border p-4 ${
                  redirectTrace.blockedReason
                    ? 'border-red-500/40 bg-red-950/20'
                    : redirectTrace.redirected
                      ? 'border-amber-500/40 bg-amber-950/15'
                      : 'border-emerald-500/25 bg-[#050505]/90'
                }`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2 text-xs font-semibold text-neutral-100">
                    <Route
                      className={`h-4 w-4 shrink-0 ${
                        redirectTrace.blockedReason
                          ? 'text-red-400'
                          : redirectTrace.redirected
                            ? 'text-amber-400'
                            : 'text-emerald-400'
                      }`}
                      aria-hidden="true"
                    />
                    <span>Redirect Path / Final Destination</span>
                  </div>
                  <span
                    className={`font-mono text-[11px] font-semibold ${
                      redirectTrace.blockedReason
                        ? 'text-red-300'
                        : redirectTrace.redirected
                          ? 'text-amber-300'
                          : 'text-emerald-300'
                    }`}
                  >
                    {redirectTrace.blockedReason
                      ? 'UNSAFE REDIRECT BLOCKED'
                      : redirectTrace.redirected
                        ? `UNMASKED (${Math.max(1, redirectTrace.hops.length - 1)} HOP${redirectTrace.hops.length - 1 === 1 ? '' : 'S'})`
                        : 'DIRECT DESTINATION'}
                  </span>
                </div>

                <div className="mt-3 space-y-2">
                  <div>
                    <p className="text-[11px] text-neutral-400">
                      Revealed Final Destination (Defanged):
                    </p>
                    <p className="mt-0.5 break-all font-mono text-xs text-emerald-300">
                      {redirectTrace.defangedFinalUrl}
                    </p>
                  </div>

                  {redirectTrace.hops.length > 0 && (
                    <div className="space-y-1.5 pt-1">
                      <p className="text-[11px] text-neutral-400">Hop Trace:</p>
                      <ol className="space-y-1">
                        {redirectTrace.hops.map((hop, idx) => (
                          <li
                            key={`${hop.defangedUrl}-${idx}`}
                            className="flex min-w-0 items-start gap-2 font-mono text-[11px] text-neutral-300"
                          >
                            <span className="shrink-0 text-neutral-500">#{idx + 1}</span>
                            <span className="shrink-0 text-cyan-400">[{hop.statusCode}]</span>
                            <ArrowRight
                              className="mt-0.5 h-3 w-3 shrink-0 text-neutral-500"
                              aria-hidden="true"
                            />
                            <span className="min-w-0 break-all">{hop.defangedUrl}</span>
                          </li>
                        ))}
                      </ol>
                    </div>
                  )}

                  {redirectTrace.note && (
                    <p className="text-xs text-neutral-400">{redirectTrace.note}</p>
                  )}
                </div>
              </div>
            )}

            <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
              {layer1.checks.map((check) => {
                const badge = getHeuristicBadge(check.status);
                const BadgeIcon = badge.icon;
                return (
                  <div
                    key={check.id}
                    className="flex min-w-0 flex-col justify-between border-b border-emerald-500/15 pb-4 last:border-b-0"
                  >
                    <div className="flex items-start justify-between gap-3">
                      <div className="min-w-0 flex-1">
                        <p className="text-xs font-medium text-neutral-400">{check.label}</p>
                        <p className="mt-1 font-mono text-sm font-medium text-neutral-100 break-all">
                          {check.value}
                        </p>
                      </div>
                      <div className={`inline-flex items-center gap-1.5 text-xs font-semibold shrink-0 ${badge.cls}`}>
                        <BadgeIcon className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>{badge.label}</span>
                      </div>
                    </div>
                    <p className="mt-2 text-xs leading-relaxed text-neutral-400">{check.detail}</p>
                  </div>
                );
              })}
            </div>
          </div>
        )}
      </div>
    </section>
  );
}

