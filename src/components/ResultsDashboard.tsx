import React, { useState } from 'react';
import {
  AlertOctagon,
  Check,
  ChevronDown,
  ChevronUp,
  Copy,
  Globe,
  Lock,
  LockOpen,
  MessageSquareWarning,
  ShieldAlert,
  ShieldCheck,
  TriangleAlert,
} from 'lucide-react';
import type { HeuristicStatus, Layer1Result, Layer2Result, VerdictLevel } from '../types/scanner';

interface ResultsDashboardProps {
  layer1: Layer1Result;
  layer2: Layer2Result | null;
  isLoadingLayer2: boolean;
  scannedAt?: string;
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

export function ResultsDashboard({
  layer1,
  layer2,
  isLoadingLayer2,
  scannedAt,
}: ResultsDashboardProps) {
  const [techExpanded, setTechExpanded] = useState(false);
  const [copiedDefanged, setCopiedDefanged] = useState(false);
  const [copiedWhatsapp, setCopiedWhatsapp] = useState(false);
  const [showWhatsappPreview, setShowWhatsappPreview] = useState(false);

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
      // Clipboard fallback if permissions block writeText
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

  const flaggedCount = layer1.checks.filter((c) => c.status !== 'pass').length;

  // Radial gauge calculations
  const score = layer2?.riskScore ?? 0;
  const radius = 48;
  const circumference = 2 * Math.PI * radius;
  const strokeOffset = circumference - (score / 100) * circumference;

  const theme = layer2 ? getVerdictTheme(layer2.verdict) : null;
  const VerdictIcon = theme?.icon ?? ShieldCheck;

  const whatsappText =
    layer2?.whatsappWarning ||
    `Security Alert (${layer2?.verdict ?? 'WARNING'}): Do not open ${layer1.defangedUrl}. Risk score: ${score}/100.`;

  return (
    <section aria-label="Scan Results Dashboard" className="space-y-6">
      {/* Primary Verdict + Risk Gauge Card */}
      <div className="rounded-xl border border-slate-800 bg-slate-800/50 p-6 md:p-8">
        {isLoadingLayer2 || !layer2 ? (
          <div className="flex flex-col gap-6 md:flex-row md:items-center md:justify-between">
            <div className="flex items-center gap-6">
              <div className="h-28 w-28 shrink-0 animate-pulse rounded-full border-4 border-slate-700 bg-slate-900/70" />
              <div className="space-y-3">
                <div className="h-4 w-36 animate-pulse rounded bg-slate-700" />
                <div className="h-7 w-64 animate-pulse rounded bg-slate-700" />
                <div className="h-4 w-72 animate-pulse rounded bg-slate-800" />
              </div>
            </div>
            <div className="text-sm text-cyan-300">
              Layer 1 heuristics complete ({flaggedCount} signal{flaggedCount === 1 ? '' : 's'} flagged). Running AI threat analysis...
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
                    className="text-slate-900"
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
                  <span className="text-[11px] font-medium text-slate-400">of 100</span>
                </div>
              </div>

              <div className="min-w-0 space-y-2">
                <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
                  <span>{layer2.scamCategory}</span>
                  <span aria-hidden="true">·</span>
                  <span>{theme?.summaryLabel}</span>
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

                <p className="break-all font-mono text-xs text-slate-300">
                  Defanged target: <span className="text-cyan-300">{layer1.defangedUrl}</span>
                </p>
              </div>
            </div>

            {/* Safe Sharing Action Buttons */}
            <div className="flex flex-wrap items-center gap-3 lg:justify-end">
              <button
                type="button"
                onClick={() => handleCopy(layer1.defangedUrl, 'defanged')}
                className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-900 px-3.5 py-2.5 text-xs font-medium text-slate-200 transition-colors hover:border-cyan-500/50 hover:bg-slate-800 whitespace-nowrap shrink-0"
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

              <button
                type="button"
                onClick={() => handleCopy(whatsappText, 'whatsapp')}
                className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-900 px-3.5 py-2.5 text-xs font-medium text-slate-200 transition-colors hover:border-emerald-500/50 hover:bg-slate-800 whitespace-nowrap shrink-0"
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
                className="text-xs font-medium text-slate-400 underline-offset-4 hover:text-slate-200 hover:underline whitespace-nowrap shrink-0"
              >
                {showWhatsappPreview ? 'Hide Alert Draft' : 'Preview Alert'}
              </button>
            </div>
          </div>
        )}

        {layer2 && !isLoadingLayer2 && showWhatsappPreview && (
          <div className="mt-5 border-t border-slate-700/60 pt-4">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-medium text-slate-400">
                WhatsApp Family Warning Draft (Safe Defanged Text)
              </span>
            </div>
            <pre className="mt-2 whitespace-pre-wrap rounded-lg bg-slate-950/80 p-3.5 font-sans text-xs leading-relaxed text-slate-200">
              {whatsappText}
            </pre>
          </div>
        )}
      </div>

      {/* Red Flags & Bilingual Explanations */}
      {layer2 && !isLoadingLayer2 && (
        <>
          {/* Red Flags */}
          <div className="rounded-xl border border-slate-800 bg-slate-800/50 p-6 md:p-7">
            <h3 className="font-display text-base font-semibold text-slate-100">
              {layer2.verdict === 'SAFE'
                ? 'Verification Signals & Security Checks'
                : 'Detected Technical & Psychological Red Flags'}
            </h3>
            <ul className="mt-4 grid grid-cols-1 gap-3 md:grid-cols-2">
              {layer2.redFlags.map((flag, idx) => (
                <li
                  key={idx}
                  className="flex items-start gap-3 border-b border-slate-700/50 pb-3 text-sm leading-relaxed text-slate-200 last:border-b-0"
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
                  <span>{flag}</span>
                </li>
              ))}
            </ul>
          </div>

          {/* Bilingual Explanations Side-by-Side (English + Sinhala) */}
          <div
            id="bilingual-guide"
            className="rounded-xl border border-slate-800 bg-slate-800/50 p-6 md:p-8"
          >
            <div className="grid grid-cols-1 gap-8 lg:grid-cols-2">
              {/* English Column */}
              <div className="flex flex-col justify-between space-y-5">
                <div>
                  <div className="flex items-center gap-2 text-xs font-medium text-cyan-400">
                    <Globe className="h-4 w-4" aria-hidden="true" />
                    <span>English Analysis</span>
                  </div>
                  <h3 className="mt-2 font-display text-lg font-semibold text-slate-100">
                    What This Means
                  </h3>
                  <p className="mt-2.5 text-sm leading-relaxed text-slate-200">
                    {layer2.explanationEn}
                  </p>
                </div>

                <div className="border-t border-slate-700/60 pt-4">
                  <h4 className="text-xs font-semibold tracking-wide text-slate-300">
                    Recommended Action
                  </h4>
                  <p className="mt-1.5 text-sm leading-relaxed text-slate-300">
                    {layer2.adviceEn}
                  </p>
                </div>
              </div>

              {/* Sinhala Column */}
              <div className="flex flex-col justify-between space-y-5 border-t border-slate-700/60 pt-6 lg:border-t-0 lg:border-l lg:pt-0 lg:pl-8">
                <div>
                  <div className="flex items-center gap-2 text-xs font-medium text-emerald-400">
                    <Globe className="h-4 w-4" aria-hidden="true" />
                    <span>සිංහල පැහැදිලි කිරීම (Sinhala)</span>
                  </div>
                  <h3 className="mt-2 font-display text-lg font-semibold text-slate-100">
                    මෙහි අර්ථය සහ අවදානම
                  </h3>
                  <p className="mt-2.5 text-sm leading-loose text-slate-200">
                    {layer2.explanationSi}
                  </p>
                </div>

                <div className="border-t border-slate-700/60 pt-4">
                  <h4 className="text-xs font-semibold text-slate-300">
                    ආරක්ෂිතව කටයුතු කළ යුතු ආකාරය
                  </h4>
                  <p className="mt-1.5 text-sm leading-loose text-slate-300">
                    {layer2.adviceSi}
                  </p>
                </div>
              </div>
            </div>
          </div>
        </>
      )}

      {/* Collapsible Layer 1 Technical Breakdown */}
      <div
        id="heuristics"
        className="rounded-xl border border-slate-800 bg-slate-800/40"
      >
        <button
          type="button"
          onClick={() => setTechExpanded((prev) => !prev)}
          aria-expanded={techExpanded}
          className="flex w-full items-center justify-between gap-4 px-6 py-4 text-left transition-colors hover:bg-slate-800/60"
        >
          <div className="flex flex-wrap items-center gap-3">
            {layer1.isHttpOnly ? (
              <LockOpen className="h-4 w-4 text-red-400" aria-hidden="true" />
            ) : (
              <Lock className="h-4 w-4 text-emerald-400" aria-hidden="true" />
            )}
            <span className="font-display text-sm font-semibold text-slate-100">
              Technical Breakdown
            </span>
            <span className="text-xs text-slate-400">
              Layer 1 Instant URL Heuristics ·{' '}
              <span
                className={
                  flaggedCount > 0 ? 'font-medium text-amber-300' : 'font-medium text-emerald-300'
                }
              >
                {flaggedCount > 0
                  ? `${flaggedCount} warning signal${flaggedCount === 1 ? '' : 's'} detected`
                  : 'All 6 structural checks passed'}
              </span>
            </span>
          </div>
          {techExpanded ? (
            <ChevronUp className="h-4 w-4 shrink-0 text-slate-400" aria-hidden="true" />
          ) : (
            <ChevronDown className="h-4 w-4 shrink-0 text-slate-400" aria-hidden="true" />
          )}
        </button>

        {techExpanded && (
          <div className="border-t border-slate-800 px-6 py-5">
            <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
              {layer1.checks.map((check) => {
                const badge = getHeuristicBadge(check.status);
                const BadgeIcon = badge.icon;
                return (
                  <div
                    key={check.id}
                    className="flex flex-col justify-between border-b border-slate-800/80 pb-4 last:border-b-0"
                  >
                    <div className="flex items-start justify-between gap-3">
                      <div>
                        <p className="text-xs font-medium text-slate-400">{check.label}</p>
                        <p className="mt-1 font-mono text-sm font-medium text-slate-100 break-all">
                          {check.value}
                        </p>
                      </div>
                      <div className={`inline-flex items-center gap-1.5 text-xs font-semibold shrink-0 ${badge.cls}`}>
                        <BadgeIcon className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>{badge.label}</span>
                      </div>
                    </div>
                    <p className="mt-2 text-xs leading-relaxed text-slate-400">{check.detail}</p>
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
