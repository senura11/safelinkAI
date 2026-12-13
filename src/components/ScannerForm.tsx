import React, { useRef, useState } from 'react';
import {
  AlertCircle,
  ImagePlus,
  Loader2,
  QrCode,
  SearchCheck,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  TriangleAlert,
  X,
} from 'lucide-react';
import { SAMPLE_SCAMS } from '../data/sampleScams';
import type { SamplePreset } from '../types/scanner';

export interface AttachedScreenshotPreview {
  name: string;
  previewUrl: string;
  sizeBytes: number;
}

interface ScannerFormProps {
  url: string;
  message: string;
  isScanning: boolean;
  validationError: string | null;
  canPrependProtocol: boolean;
  screenshot: AttachedScreenshotPreview | null;
  screenshotError: string | null;
  onUrlChange: (value: string) => void;
  onMessageChange: (value: string) => void;
  onPrependProtocol: (scheme: 'https://' | 'http://') => void;
  onScreenshotSelect: (file: File) => void;
  onClearScreenshot: () => void;
  onScan: (e?: React.FormEvent) => void;
  onSelectSample: (preset: SamplePreset) => void;
  onOpenQrModal: () => void;
  onClearAll: () => void;
}

function formatFileSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function ScannerForm({
  url,
  message,
  isScanning,
  validationError,
  canPrependProtocol,
  screenshot,
  screenshotError,
  onUrlChange,
  onMessageChange,
  onPrependProtocol,
  onScreenshotSelect,
  onClearScreenshot,
  onScan,
  onSelectSample,
  onOpenQrModal,
  onClearAll,
}: ScannerFormProps) {
  const screenshotInputRef = useRef<HTMLInputElement | null>(null);
  const [isDraggingImage, setIsDraggingImage] = useState(false);

  const getToneIcon = (tone: SamplePreset['tone']) => {
    if (tone === 'danger') {
      return <ShieldAlert className="h-3.5 w-3.5 text-red-400" aria-hidden="true" />;
    }
    if (tone === 'warn') {
      return <TriangleAlert className="h-3.5 w-3.5 text-amber-400" aria-hidden="true" />;
    }
    return <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />;
  };

  const handleFileInputChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (file) {
      onScreenshotSelect(file);
    }
    e.target.value = '';
  };

  const handleDrop = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    setIsDraggingImage(false);
    if (isScanning) return;
    const file = e.dataTransfer.files?.[0];
    if (file) {
      onScreenshotSelect(file);
    }
  };

  return (
    <section
      id="scanner"
      aria-label="Phishing URL and Message Scanner"
      className="rounded-xl border border-emerald-500/25 bg-[#0d0d0d]/85 backdrop-blur-sm p-4 sm:p-6 md:p-8"
    >
      <form onSubmit={onScan} noValidate className="space-y-6">
        {/* URL Input Field */}
        <div>
          <div className="flex flex-wrap items-center justify-between gap-2.5">
            <label
              htmlFor="suspicious-url-input"
              className="block text-sm font-medium text-neutral-200"
            >
              Suspicious URL{' '}
              {screenshot ? (
                <span className="font-normal text-emerald-400/90">(Optional with screenshot)</span>
              ) : (
                <span className="text-emerald-400">*</span>
              )}
            </label>

            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => screenshotInputRef.current?.click()}
                disabled={isScanning}
                className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/35 bg-[#050505]/90 px-3 py-1.5 text-xs font-medium text-cyan-300 transition-colors hover:border-cyan-400/70 hover:bg-[#141414] disabled:opacity-50 whitespace-nowrap shrink-0"
              >
                <ImagePlus className="h-3.5 w-3.5" aria-hidden="true" />
                Upload Scam Screenshot
              </button>

              <button
                type="button"
                onClick={onOpenQrModal}
                disabled={isScanning}
                className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/30 bg-[#050505]/90 px-3 py-1.5 text-xs font-medium text-emerald-300 transition-colors hover:border-emerald-400/60 hover:bg-[#141414] disabled:opacity-50 whitespace-nowrap shrink-0"
              >
                <QrCode className="h-3.5 w-3.5" aria-hidden="true" />
                Extract from QR Code
              </button>
            </div>
          </div>

          <input
            ref={screenshotInputRef}
            type="file"
            accept="image/png,image/jpeg,image/webp,image/gif"
            onChange={handleFileInputChange}
            className="hidden"
            aria-label="Upload scam screenshot image"
          />

          <div className="relative mt-2">
            <input
              id="suspicious-url-input"
              type="text"
              value={url}
              onChange={(e) => onUrlChange(e.target.value)}
              placeholder={
                screenshot
                  ? 'Optional: paste link manually or let AI extract links from your screenshot...'
                  : 'Paste link here (e.g., http://sampath-bank-verify.xyz or https://bit.ly/...)'
              }
              disabled={isScanning}
              aria-invalid={Boolean(validationError)}
              className={`w-full rounded-lg border bg-[#050505]/95 py-3.5 pr-11 pl-4 font-mono text-sm text-neutral-100 placeholder:text-neutral-500 focus:outline-none focus:ring-2 transition-colors ${
                validationError
                  ? 'border-red-500/70 focus:ring-red-500/30'
                  : 'border-emerald-500/25 focus:border-emerald-400 focus:ring-emerald-500/25'
              }`}
            />
            {(url || screenshot || message) && !isScanning && (
              <button
                type="button"
                onClick={onClearAll}
                className="absolute top-1/2 right-3 -translate-y-1/2 rounded-md p-1 text-neutral-400 transition-colors hover:bg-neutral-800 hover:text-neutral-100"
                aria-label="Clear URL, screenshot, and message"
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
                    className="rounded-md border border-emerald-500/30 bg-[#050505] px-2.5 py-1 font-mono text-xs text-emerald-300 hover:bg-[#141414] whitespace-nowrap"
                  >
                    Use https://
                  </button>
                  <button
                    type="button"
                    onClick={() => onPrependProtocol('http://')}
                    className="rounded-md border border-amber-500/30 bg-[#050505] px-2.5 py-1 font-mono text-xs text-amber-300 hover:bg-[#141414] whitespace-nowrap"
                  >
                    Use http://
                  </button>
                </div>
              )}
            </div>
          )}
        </div>

        {/* Screenshot Dropzone / Preview Card */}
        <div>
          {screenshot ? (
            <div className="flex flex-col gap-3 rounded-lg border border-cyan-500/35 bg-[#050505]/95 p-3.5 sm:flex-row sm:items-center sm:justify-between">
              <div className="flex min-w-0 items-center gap-3.5">
                <img
                  src={screenshot.previewUrl}
                  alt="Uploaded scam screenshot preview"
                  className="h-16 w-16 shrink-0 rounded-md border border-emerald-500/25 object-cover bg-black"
                />
                <div className="min-w-0 flex-1">
                  <p className="text-xs font-semibold text-cyan-300">
                    Scam Screenshot Attached (Multimodal AI Vision Ready)
                  </p>
                  <p className="mt-0.5 truncate font-mono text-xs text-neutral-200">
                    {screenshot.name}
                  </p>
                  <p className="mt-0.5 text-[11px] text-neutral-400">
                    {formatFileSize(screenshot.sizeBytes)} · AI will read text &amp; embedded links
                  </p>
                </div>
              </div>

              <div className="flex items-center gap-2 shrink-0">
                <button
                  type="button"
                  onClick={() => screenshotInputRef.current?.click()}
                  disabled={isScanning}
                  className="rounded-lg border border-emerald-500/25 bg-[#0d0d0d] px-3 py-1.5 text-xs font-medium text-neutral-200 transition-colors hover:border-emerald-400/60 hover:bg-[#141414] disabled:opacity-50 whitespace-nowrap"
                >
                  Replace
                </button>
                <button
                  type="button"
                  onClick={onClearScreenshot}
                  disabled={isScanning}
                  className="inline-flex items-center gap-1 rounded-lg border border-red-500/30 bg-[#0d0d0d] px-3 py-1.5 text-xs font-medium text-red-300 transition-colors hover:bg-red-950/50 disabled:opacity-50 whitespace-nowrap"
                >
                  <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                  Remove
                </button>
              </div>
            </div>
          ) : (
            <div
              onDragOver={(e) => {
                e.preventDefault();
                if (!isScanning) setIsDraggingImage(true);
              }}
              onDragLeave={() => setIsDraggingImage(false)}
              onDrop={handleDrop}
              onClick={() => {
                if (!isScanning) screenshotInputRef.current?.click();
              }}
              role="button"
              tabIndex={0}
              onKeyDown={(e) => {
                if ((e.key === 'Enter' || e.key === ' ') && !isScanning) {
                  e.preventDefault();
                  screenshotInputRef.current?.click();
                }
              }}
              aria-label="Drop or select a suspicious SMS, WhatsApp, or email screenshot"
              className={`flex cursor-pointer flex-col items-center justify-center gap-1.5 rounded-lg border border-dashed px-4 py-4 text-center transition-colors sm:flex-row sm:justify-between sm:text-left ${
                isDraggingImage
                  ? 'border-cyan-400 bg-cyan-950/20'
                  : 'border-emerald-500/25 bg-[#050505]/70 hover:border-emerald-400/50 hover:bg-[#080808]'
              }`}
            >
              <div className="flex items-center gap-3">
                <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-cyan-500/25 bg-cyan-500/10 text-cyan-300">
                  <ImagePlus className="h-4 w-4" aria-hidden="true" />
                </div>
                <div>
                  <p className="text-xs font-medium text-neutral-200">
                    Drop a suspicious SMS, WhatsApp, or Email screenshot here
                  </p>
                  <p className="text-[11px] text-neutral-400">
                    PNG, JPG, WebP, or GIF (max 6 MB) · No URL needed if screenshot is attached
                  </p>
                </div>
              </div>
              <span className="text-xs font-medium text-cyan-300 whitespace-nowrap shrink-0">
                Browse Image
              </span>
            </div>
          )}

          {screenshotError && (
            <div
              role="alert"
              className="mt-2 flex items-center gap-2 rounded-lg border border-red-500/40 bg-red-950/30 px-3 py-2 text-xs text-red-200"
            >
              <AlertCircle className="h-3.5 w-3.5 shrink-0 text-red-400" aria-hidden="true" />
              <span>{screenshotError}</span>
            </div>
          )}
        </div>

        {/* Optional Message Textarea */}
        <div>
          <div className="flex items-center justify-between gap-2">
            <label
              htmlFor="scam-message-input"
              className="block text-sm font-medium text-neutral-200"
            >
              Accompanying SMS, WhatsApp, or Email Text{' '}
              <span className="font-normal text-neutral-400">(Optional)</span>
            </label>
          </div>
          <textarea
            id="scam-message-input"
            rows={3}
            value={message}
            onChange={(e) => onMessageChange(e.target.value)}
            disabled={isScanning}
            placeholder="Paste the message sent with the link so AI can spot urgency traps, bank impersonation, or social engineering..."
            className="mt-2 w-full resize-y rounded-lg border border-emerald-500/25 bg-[#050505]/95 px-4 py-3 text-sm leading-relaxed text-neutral-100 placeholder:text-neutral-500 focus:border-emerald-400 focus:outline-none focus:ring-2 focus:ring-emerald-500/25 transition-colors"
          />
        </div>

        {/* Action Row & Sample Presets */}
        <div className="flex flex-col gap-5 border-t border-emerald-500/20 pt-5 lg:flex-row lg:items-center lg:justify-between">
          <div className="flex flex-wrap items-center gap-2">
            <span className="mr-1 text-xs font-medium text-neutral-400 whitespace-nowrap">
              Try Sample Scam:
            </span>
            {SAMPLE_SCAMS.map((preset) => (
              <button
                key={preset.id}
                type="button"
                disabled={isScanning}
                onClick={() => onSelectSample(preset)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/25 bg-[#050505]/90 px-3 py-2 text-xs font-medium text-neutral-200 transition-colors hover:border-emerald-400/50 hover:bg-[#141414] disabled:opacity-50 whitespace-nowrap shrink-0"
              >
                {getToneIcon(preset.tone)}
                <span>{preset.label}</span>
              </button>
            ))}
          </div>

          <button
            type="submit"
            disabled={isScanning}
            className="inline-flex w-full items-center justify-center gap-2 rounded-lg bg-emerald-500 px-6 py-3 text-sm font-semibold text-neutral-950 transition-colors hover:bg-emerald-400 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-emerald-400 disabled:cursor-not-allowed disabled:opacity-70 whitespace-nowrap shrink-0 sm:w-auto sm:min-w-[168px]"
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

