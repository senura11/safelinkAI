import React from 'react';
import {
  AlertCircle,
  Loader2,
  QrCode,
  SearchCheck,
  ShieldAlert,
  ShieldCheck,
  TriangleAlert,
  X,
} from 'lucide-react';
import { SAMPLE_SCAMS } from '../data/sampleScams';
import type { SamplePreset } from '../types/scanner';

interface ScannerFormProps {
  url: string;
  message: string;
  isScanning: boolean;
  validationError: string | null;
  canPrependProtocol: boolean;
  onUrlChange: (value: string) => void;
  onMessageChange: (value: string) => void;
  onPrependProtocol: (scheme: 'https://' | 'http://') => void;
  onScan: (e?: React.FormEvent) => void;
  onSelectSample: (preset: SamplePreset) => void;
  onOpenQrModal: () => void;
  onClearAll: () => void;
}

export function ScannerForm({
  url,
  message,
  isScanning,
  validationError,
  canPrependProtocol,
  onUrlChange,
  onMessageChange,
  onPrependProtocol,
  onScan,
  onSelectSample,
  onOpenQrModal,
  onClearAll,
}: ScannerFormProps) {
  const getToneIcon = (tone: SamplePreset['tone']) => {
    if (tone === 'danger') {
      return <ShieldAlert className="h-3.5 w-3.5 text-red-400" aria-hidden="true" />;
    }
    if (tone === 'warn') {
      return <TriangleAlert className="h-3.5 w-3.5 text-amber-400" aria-hidden="true" />;
    }
    return <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />;
  };

  return (
    <section
      id="scanner"
      aria-label="Phishing URL and Message Scanner"
      className="rounded-xl border border-slate-800 bg-slate-800/50 p-6 md:p-8"
    >
      <form onSubmit={onScan} noValidate className="space-y-6">
        {/* URL Input Field */}
        <div>
          <div className="flex flex-wrap items-center justify-between gap-3">
            <label
              htmlFor="suspicious-url-input"
              className="block text-sm font-medium text-slate-200"
            >
              Suspicious URL <span className="text-cyan-400">*</span>
            </label>
            <button
              type="button"
              onClick={onOpenQrModal}
              disabled={isScanning}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900/90 px-3 py-1.5 text-xs font-medium text-cyan-300 transition-colors hover:border-cyan-500/50 hover:bg-slate-800 disabled:opacity-50 whitespace-nowrap shrink-0"
            >
              <QrCode className="h-3.5 w-3.5" aria-hidden="true" />
              Extract from QR Code
            </button>
          </div>

          <div className="relative mt-2">
            <input
              id="suspicious-url-input"
              type="text"
              value={url}
              onChange={(e) => onUrlChange(e.target.value)}
              placeholder="Paste link here (e.g., http://sampath-bank-verify.xyz)"
              disabled={isScanning}
              aria-invalid={Boolean(validationError)}
              className={`w-full rounded-lg border bg-slate-950/90 py-3.5 pr-11 pl-4 font-mono text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none focus:ring-2 transition-colors ${
                validationError
                  ? 'border-red-500/70 focus:ring-red-500/30'
                  : 'border-slate-700 focus:border-cyan-500 focus:ring-cyan-500/25'
              }`}
            />
            {url && !isScanning && (
              <button
                type="button"
                onClick={onClearAll}
                className="absolute top-1/2 right-3 -translate-y-1/2 rounded-md p-1 text-slate-400 transition-colors hover:bg-slate-800 hover:text-slate-100"
                aria-label="Clear URL and message"
              >
                <X className="h-4 w-4" />
              </button>
            )}
          </div>

          {validationError && (
            <div
              role="alert"
              className="mt-2.5 flex flex-wrap items-center justify-between gap-3 rounded-lg border border-red-500/40 bg-red-950/30 px-3.5 py-2.5 text-sm text-red-200"
            >
              <div className="flex items-start gap-2">
                <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-400" aria-hidden="true" />
                <span>{validationError}</span>
              </div>
              {canPrependProtocol && (
                <div className="flex items-center gap-2 shrink-0">
                  <button
                    type="button"
                    onClick={() => onPrependProtocol('https://')}
                    className="rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1 font-mono text-xs text-cyan-300 hover:bg-slate-800 whitespace-nowrap"
                  >
                    Use https://
                  </button>
                  <button
                    type="button"
                    onClick={() => onPrependProtocol('http://')}
                    className="rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1 font-mono text-xs text-amber-300 hover:bg-slate-800 whitespace-nowrap"
                  >
                    Use http://
                  </button>
                </div>
              )}
            </div>
          )}
        </div>

        {/* Optional Message Textarea */}
        <div>
          <div className="flex items-center justify-between gap-2">
            <label
              htmlFor="scam-message-input"
              className="block text-sm font-medium text-slate-200"
            >
              Accompanying SMS, WhatsApp, or Email Text{' '}
              <span className="font-normal text-slate-400">(Optional)</span>
            </label>
          </div>
          <textarea
            id="scam-message-input"
            rows={3}
            value={message}
            onChange={(e) => onMessageChange(e.target.value)}
            disabled={isScanning}
            placeholder="Paste the message sent with the link so AI can spot urgency traps, bank impersonation, or social engineering..."
            className="mt-2 w-full resize-y rounded-lg border border-slate-700 bg-slate-950/90 px-4 py-3 text-sm leading-relaxed text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none focus:ring-2 focus:ring-cyan-500/25 transition-colors"
          />
        </div>

        {/* Action Row & Sample Presets */}
        <div className="flex flex-col gap-5 border-t border-slate-700/60 pt-5 lg:flex-row lg:items-center lg:justify-between">
          <div className="flex flex-wrap items-center gap-2">
            <span className="mr-1 text-xs font-medium text-slate-400 whitespace-nowrap">
              Try Sample Scam:
            </span>
            {SAMPLE_SCAMS.map((preset) => (
              <button
                key={preset.id}
                type="button"
                disabled={isScanning}
                onClick={() => onSelectSample(preset)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900/80 px-3 py-2 text-xs font-medium text-slate-200 transition-colors hover:border-slate-500 hover:bg-slate-800 disabled:opacity-50 whitespace-nowrap shrink-0"
              >
                {getToneIcon(preset.tone)}
                <span>{preset.label}</span>
              </button>
            ))}
          </div>

          <button
            type="submit"
            disabled={isScanning}
            className="inline-flex min-w-[168px] items-center justify-center gap-2 rounded-lg bg-emerald-500 px-6 py-3 text-sm font-semibold text-slate-950 transition-colors hover:bg-emerald-400 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-emerald-400 disabled:cursor-not-allowed disabled:opacity-70 whitespace-nowrap shrink-0"
          >
            {isScanning ? (
              <>
                <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                <span>Scanning...</span>
              </>
            ) : (
              <>
                <SearchCheck className="h-4 w-4" aria-hidden="true" />
                <span>Scan Now</span>
              </>
            )}
          </button>
        </div>
      </form>
    </section>
  );
}
