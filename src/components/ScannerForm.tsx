import React, { useEffect, useRef, useState } from 'react';
import jsQR from 'jsqr';
import {
  AlertCircle,
  Camera,
  CheckCircle2,
  ImagePlus,
  ImageUp,
  Link2,
  Loader2,
  MessageSquareText,
  QrCode,
  SearchCheck,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  TriangleAlert,
  X,
} from 'lucide-react';
import { SAMPLE_SCAMS } from '../data/sampleScams';
import type { SamplePreset, ScanInputMode } from '../types/scanner';
import { defangTextPreview, defangUrl, validateUrlInput } from '../utils/heuristics';

export interface AttachedScreenshotPreview {
  name: string;
  previewUrl: string;
  sizeBytes: number;
}

interface ScannerFormProps {
  scanMode: ScanInputMode;
  url: string;
  message: string;
  qrPayload: string;
  isScanning: boolean;
  validationError: string | null;
  canPrependProtocol: boolean;
  screenshot: AttachedScreenshotPreview | null;
  screenshotError: string | null;
  onModeChange: (mode: ScanInputMode) => void;
  onUrlChange: (value: string) => void;
  onMessageChange: (value: string) => void;
  onQrPayloadChange: (payload: string) => void;
  onPrependProtocol: (scheme: 'https://' | 'http://') => void;
  onScreenshotSelect: (file: File) => void;
  onClearScreenshot: () => void;
  onScan: (e?: React.FormEvent) => void;
  onSelectSample: (preset: SamplePreset) => void;
  onClearAll: () => void;
}

const MODE_OPTIONS: Array<{
  id: ScanInputMode;
  label: string;
  Icon: React.ComponentType<{ className?: string; 'aria-hidden'?: boolean }>;
}> = [
  { id: 'url', label: 'Link / URL', Icon: Link2 },
  { id: 'text', label: 'SMS / Text', Icon: MessageSquareText },
  { id: 'screenshot', label: 'Screenshot', Icon: ImagePlus },
  { id: 'qr', label: 'QR Code', Icon: QrCode },
];

function formatFileSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function extractQrPayload(raw: string): string {
  const trimmed = raw.trim();
  const urlMatch = trimmed.match(/https?:\/\/[^\s]+/i);
  if (urlMatch) {
    return urlMatch[0];
  }
  return trimmed;
}

function formatSafeQrDisplay(payload: string): string {
  const trimmed = payload.trim();
  if (validateUrlInput(trimmed).valid) {
    return defangUrl(trimmed);
  }
  return defangTextPreview(trimmed, 180);
}

export function ScannerForm({
  scanMode,
  url,
  message,
  qrPayload,
  isScanning,
  validationError,
  canPrependProtocol,
  screenshot,
  screenshotError,
  onModeChange,
  onUrlChange,
  onMessageChange,
  onQrPayloadChange,
  onPrependProtocol,
  onScreenshotSelect,
  onClearScreenshot,
  onScan,
  onSelectSample,
  onClearAll,
}: ScannerFormProps) {
  const screenshotInputRef = useRef<HTMLInputElement | null>(null);
  const qrFileInputRef = useRef<HTMLInputElement | null>(null);
  const videoRef = useRef<HTMLVideoElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const streamRef = useRef<MediaStream | null>(null);
  const rafRef = useRef<number | null>(null);

  const [isDraggingImage, setIsDraggingImage] = useState(false);
  const [isDraggingQr, setIsDraggingQr] = useState(false);
  const [qrSource, setQrSource] = useState<'upload' | 'camera'>('upload');
  const [qrError, setQrError] = useState<string | null>(null);
  const [cameraActive, setCameraActive] = useState(false);

  const stopCamera = () => {
    if (rafRef.current !== null) {
      cancelAnimationFrame(rafRef.current);
      rafRef.current = null;
    }
    if (streamRef.current) {
      streamRef.current.getTracks().forEach((track) => track.stop());
      streamRef.current = null;
    }
    setCameraActive(false);
  };

  // Stop camera immediately if user leaves QR mode, switches to Upload, or finishes decoding
  useEffect(() => {
    if (scanMode !== 'qr') {
      stopCamera();
      setQrError(null);
      setQrSource('upload');
      return;
    }
    if (qrSource !== 'camera' || qrPayload) {
      stopCamera();
      return;
    }

    let cancelled = false;

    const startCamera = async () => {
      setQrError(null);
      if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
        setQrError('Camera access is unavailable in this browser. Upload a QR code image instead.');
        return;
      }

      try {
        const stream = await navigator.mediaDevices.getUserMedia({
          video: { facingMode: 'environment' },
        });
        if (cancelled) {
          stream.getTracks().forEach((t) => t.stop());
          return;
        }
        streamRef.current = stream;
        if (videoRef.current) {
          videoRef.current.srcObject = stream;
          await videoRef.current.play();
          setCameraActive(true);
          scanFrame();
        }
      } catch {
        if (!cancelled) {
          setQrError(
            'Camera permission was denied or no camera was found. You can upload a QR screenshot instead.'
          );
        }
      }
    };

    const scanFrame = () => {
      if (cancelled || !videoRef.current || !canvasRef.current) return;
      const video = videoRef.current;
      const canvas = canvasRef.current;

      if (video.readyState === video.HAVE_ENOUGH_DATA && video.videoWidth > 0) {
        canvas.width = video.videoWidth;
        canvas.height = video.videoHeight;
        const ctx = canvas.getContext('2d', { willReadFrequently: true });
        if (ctx) {
          ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
          const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
          const code = jsQR(imageData.data, imageData.width, imageData.height, {
            inversionAttempts: 'dontInvert',
          });
          if (code && code.data) {
            stopCamera();
            onQrPayloadChange(extractQrPayload(code.data));
            return;
          }
        }
      }
      rafRef.current = requestAnimationFrame(scanFrame);
    };

    void startCamera();

    return () => {
      cancelled = true;
      stopCamera();
    };
  }, [scanMode, qrSource, qrPayload, onQrPayloadChange]);

  useEffect(() => {
    return () => {
      stopCamera();
    };
  }, []);

  const getToneIcon = (tone: SamplePreset['tone']) => {
    if (tone === 'danger') {
      return <ShieldAlert className="h-3.5 w-3.5 text-red-400" aria-hidden="true" />;
    }
    if (tone === 'warn') {
      return <TriangleAlert className="h-3.5 w-3.5 text-amber-400" aria-hidden="true" />;
    }
    return <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />;
  };

  const handleScreenshotFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (file) {
      onScreenshotSelect(file);
    }
    e.target.value = '';
  };

  const handleScreenshotDrop = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    setIsDraggingImage(false);
    if (isScanning) return;
    const file = e.dataTransfer.files?.[0];
    if (file) {
      onScreenshotSelect(file);
    }
  };

  const decodeQrImageFile = (file: File) => {
    setQrError(null);
    if (!file.type.startsWith('image/')) {
      setQrError('Please select a valid image file (PNG, JPG, or WebP) containing a QR code.');
      return;
    }

    const reader = new FileReader();
    reader.onload = () => {
      const img = new Image();
      img.onload = () => {
        const canvas = document.createElement('canvas');
        canvas.width = img.width;
        canvas.height = img.height;
        const ctx = canvas.getContext('2d');
        if (!ctx) {
          setQrError('Could not initialize QR image decoder.');
          return;
        }
        ctx.drawImage(img, 0, 0);
        const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
        const code = jsQR(imageData.data, imageData.width, imageData.height, {
          inversionAttempts: 'attemptBoth',
        });

        if (code && code.data) {
          onQrPayloadChange(extractQrPayload(code.data));
        } else {
          setQrError('No readable QR code was detected in that image. Try a clearer crop.');
        }
      };
      img.onerror = () => {
        setQrError('Unable to load the selected QR image.');
      };
      if (typeof reader.result === 'string') {
        img.src = reader.result;
      }
    };
    reader.readAsDataURL(file);
  };

  const handleQrFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (file) {
      decodeQrImageFile(file);
    }
    e.target.value = '';
  };

  const handleQrDrop = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    setIsDraggingQr(false);
    if (isScanning) return;
    const file = e.dataTransfer.files?.[0];
    if (file) {
      decodeQrImageFile(file);
    }
  };

  const scanButtonLabel =
    scanMode === 'url'
      ? 'Scan Link'
      : scanMode === 'text'
        ? 'Scan Message'
        : scanMode === 'screenshot'
          ? 'Scan Screenshot'
          : 'Scan QR Code';

  return (
    <section
      id="scanner"
      aria-label="Phishing URL, Message, Screenshot, and QR Scanner"
      className="rounded-xl border border-emerald-500/25 bg-[#0d0d0d]/85 backdrop-blur-sm p-4 sm:p-6 md:p-8"
    >
      <form onSubmit={onScan} noValidate className="space-y-6">
        {/* Strict Single-Mode Segmented Selector */}
        <div className="space-y-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs font-medium text-neutral-300">
              Select Scan Input Mode
            </span>
            <span className="text-xs text-neutral-400">
              One input type per scan · Switching mode resets previous input
            </span>
          </div>

          <div
            role="tablist"
            aria-label="Scan input mode"
            className="grid grid-cols-2 gap-1.5 rounded-lg border border-emerald-500/20 bg-[#050505] p-1.5 sm:grid-cols-4"
          >
            {MODE_OPTIONS.map(({ id, label, Icon }) => {
              const isActive = scanMode === id;
              return (
                <button
                  key={id}
                  type="button"
                  role="tab"
                  aria-selected={isActive}
                  disabled={isScanning}
                  onClick={() => onModeChange(id)}
                  className={`flex min-h-[42px] items-center justify-center gap-2 rounded-md border px-3 py-2 text-xs font-semibold transition-colors whitespace-nowrap disabled:opacity-50 ${
                    isActive
                      ? 'border-emerald-400/50 bg-emerald-500/15 text-emerald-300'
                      : 'border-transparent text-neutral-400 hover:bg-[#111111] hover:text-neutral-200'
                  }`}
                >
                  <Icon className="h-4 w-4 shrink-0" aria-hidden={true} />
                  <span>{label}</span>
                </button>
              );
            })}
          </div>
        </div>

        {/* MODE 1: LINK / URL ONLY */}
        {scanMode === 'url' && (
          <div>
            <label
              htmlFor="suspicious-url-input"
              className="block text-sm font-medium text-neutral-200"
            >
              Suspicious Link (URL Only) <span className="text-emerald-400">*</span>
            </label>

            <div className="relative mt-2">
              <input
                id="suspicious-url-input"
                type="text"
                value={url}
                onChange={(e) => onUrlChange(e.target.value)}
                placeholder="Paste link here (e.g., http://sampath-bank-verify.xyz or https://bit.ly/...)"
                disabled={isScanning}
                aria-invalid={Boolean(validationError)}
                className={`w-full rounded-lg border bg-[#050505]/95 py-3.5 pr-11 pl-4 font-mono text-sm text-neutral-100 placeholder:text-neutral-500 focus:outline-none focus:ring-2 transition-colors ${
                  validationError
                    ? 'border-red-500/70 focus:ring-red-500/30'
                    : 'border-emerald-500/25 focus:border-emerald-400 focus:ring-emerald-500/25'
                }`}
              />
              {url && !isScanning && (
                <button
                  type="button"
                  onClick={onClearAll}
                  className="absolute top-1/2 right-3 -translate-y-1/2 rounded-md p-1.5 text-neutral-400 transition-colors hover:bg-neutral-800 hover:text-neutral-100"
                  aria-label="Clear URL input"
                >
                  <X className="h-4 w-4" />
                </button>
              )}
            </div>

            <p className="mt-2 text-xs text-neutral-400">
              Runs instant URL heuristics, live RDAP domain age lookup, safe redirect unmasking, and AI threat analysis.
            </p>
          </div>
        )}

        {/* MODE 2: SMS / TEXT ONLY */}
        {scanMode === 'text' && (
          <div>
            <div className="flex items-center justify-between gap-2">
              <label
                htmlFor="scam-message-input"
                className="block text-sm font-medium text-neutral-200"
              >
                Suspicious SMS, WhatsApp, or Email Message <span className="text-emerald-400">*</span>
              </label>
              {message && !isScanning && (
                <button
                  type="button"
                  onClick={onClearAll}
                  className="inline-flex items-center gap-1 text-xs font-medium text-neutral-400 transition-colors hover:text-neutral-200 whitespace-nowrap"
                >
                  <X className="h-3.5 w-3.5" aria-hidden="true" />
                  Clear text
                </button>
              )}
            </div>

            <textarea
              id="scam-message-input"
              rows={4}
              value={message}
              onChange={(e) => onMessageChange(e.target.value)}
              disabled={isScanning}
              aria-invalid={Boolean(validationError)}
              placeholder="Paste the full SMS, WhatsApp, or email message here to detect bank impersonation, OTP traps, customs-fee scams, or fake job/prize lures..."
              className={`mt-2 w-full resize-y rounded-lg border bg-[#050505]/95 px-4 py-3 text-sm leading-relaxed text-neutral-100 placeholder:text-neutral-500 focus:outline-none focus:ring-2 transition-colors ${
                validationError
                  ? 'border-red-500/70 focus:ring-red-500/30'
                  : 'border-emerald-500/25 focus:border-emerald-400 focus:ring-emerald-500/25'
              }`}
            />

            <p className="mt-2 text-xs text-neutral-400">
              Analyzes social engineering tactics, urgency language, and any links embedded inside the message text.
            </p>
          </div>
        )}

        {/* MODE 3: SCREENSHOT ONLY */}
        {scanMode === 'screenshot' && (
          <div>
            <p className="mb-2 text-sm font-medium text-neutral-200">
              Upload Scam Screenshot <span className="text-emerald-400">*</span>
            </p>

            <input
              ref={screenshotInputRef}
              type="file"
              accept="image/png,image/jpeg,image/webp,image/gif"
              onChange={handleScreenshotFileChange}
              className="hidden"
              aria-label="Upload scam screenshot image"
            />

            {screenshot ? (
              <div className="flex flex-col gap-3 rounded-lg border border-cyan-500/35 bg-[#050505]/95 p-4 sm:flex-row sm:items-center sm:justify-between">
                <div className="flex min-w-0 items-center gap-3.5">
                  <img
                    src={screenshot.previewUrl}
                    alt="Uploaded scam screenshot preview"
                    className="h-16 w-16 shrink-0 rounded-md border border-emerald-500/25 object-cover bg-black"
                  />
                  <div className="min-w-0 flex-1">
                    <p className="text-xs font-semibold text-cyan-300">
                      Scam Screenshot Attached · Multimodal AI Vision Ready
                    </p>
                    <p className="mt-0.5 truncate font-mono text-xs text-neutral-200">
                      {screenshot.name}
                    </p>
                    <p className="mt-0.5 text-[11px] text-neutral-400">
                      {formatFileSize(screenshot.sizeBytes)} · AI will read visible text &amp; embedded links
                    </p>
                  </div>
                </div>

                <div className="flex items-center gap-2 shrink-0">
                  <button
                    type="button"
                    onClick={() => screenshotInputRef.current?.click()}
                    disabled={isScanning}
                    className="rounded-lg border border-emerald-500/25 bg-[#0d0d0d] px-3 py-2 text-xs font-medium text-neutral-200 transition-colors hover:border-emerald-400/60 hover:bg-[#141414] disabled:opacity-50 whitespace-nowrap"
                  >
                    Replace
                  </button>
                  <button
                    type="button"
                    onClick={onClearScreenshot}
                    disabled={isScanning}
                    className="inline-flex items-center gap-1 rounded-lg border border-red-500/30 bg-[#0d0d0d] px-3 py-2 text-xs font-medium text-red-300 transition-colors hover:bg-red-950/50 disabled:opacity-50 whitespace-nowrap"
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
                onDrop={handleScreenshotDrop}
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
                className={`flex cursor-pointer flex-col items-center justify-center gap-2 rounded-lg border border-dashed px-6 py-9 text-center transition-colors ${
                  isDraggingImage
                    ? 'border-cyan-400 bg-cyan-950/20'
                    : 'border-emerald-500/30 bg-[#050505]/80 hover:border-emerald-400/60 hover:bg-[#080808]'
                }`}
              >
                <div className="flex h-11 w-11 items-center justify-center rounded-lg border border-cyan-500/25 bg-cyan-500/10 text-cyan-300">
                  <ImagePlus className="h-5 w-5" aria-hidden="true" />
                </div>
                <p className="text-sm font-medium text-neutral-200">
                  Drop a suspicious SMS, WhatsApp, or Email screenshot here
                </p>
                <p className="text-xs text-neutral-400">
                  PNG, JPG, WebP, or GIF (max 6 MB) · Click anywhere to browse image
                </p>
              </div>
            )}

            {screenshotError && (
              <div
                role="alert"
                className="mt-2.5 flex items-center gap-2 rounded-lg border border-red-500/40 bg-red-950/30 px-3.5 py-2.5 text-xs text-red-200"
              >
                <AlertCircle className="h-4 w-4 shrink-0 text-red-400" aria-hidden="true" />
                <span>{screenshotError}</span>
              </div>
            )}
          </div>
        )}

        {/* MODE 4: QR CODE ONLY */}
        {scanMode === 'qr' && (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2.5">
              <p className="text-sm font-medium text-neutral-200">
                Scan or Upload QR Code <span className="text-emerald-400">*</span>
              </p>

              {!qrPayload && (
                <div className="inline-flex items-center gap-1 rounded-lg border border-emerald-500/20 bg-[#050505] p-1">
                  <button
                    type="button"
                    disabled={isScanning}
                    onClick={() => {
                      setQrError(null);
                      setQrSource('upload');
                    }}
                    className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                      qrSource === 'upload'
                        ? 'bg-emerald-500/15 text-emerald-300'
                        : 'text-neutral-400 hover:text-neutral-200'
                    }`}
                  >
                    <ImageUp className="h-3.5 w-3.5" aria-hidden="true" />
                    Upload QR Image
                  </button>
                  <button
                    type="button"
                    disabled={isScanning}
                    onClick={() => {
                      setQrError(null);
                      setQrSource('camera');
                    }}
                    className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                      qrSource === 'camera'
                        ? 'bg-emerald-500/15 text-emerald-300'
                        : 'text-neutral-400 hover:text-neutral-200'
                    }`}
                  >
                    <Camera className="h-3.5 w-3.5" aria-hidden="true" />
                    Use Camera
                  </button>
                </div>
              )}
            </div>

            <input
              ref={qrFileInputRef}
              type="file"
              accept="image/*"
              onChange={handleQrFileChange}
              className="hidden"
              aria-label="Upload QR code image"
            />

            {qrPayload ? (
              <div className="rounded-lg border border-emerald-500/40 bg-emerald-950/15 p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2 text-xs font-semibold text-emerald-300">
                    <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden="true" />
                    <span>QR Code Decoded Safely (Defanged Preview)</span>
                  </div>
                  <button
                    type="button"
                    disabled={isScanning}
                    onClick={() => {
                      setQrError(null);
                      onQrPayloadChange('');
                    }}
                    className="inline-flex items-center gap-1 rounded-md border border-emerald-500/25 bg-[#050505] px-2.5 py-1 text-xs font-medium text-neutral-300 transition-colors hover:border-red-500/40 hover:text-red-300 whitespace-nowrap"
                  >
                    <Trash2 className="h-3 w-3" aria-hidden="true" />
                    Scan Another QR
                  </button>
                </div>

                <p className="mt-2.5 break-all rounded-md border border-emerald-500/15 bg-[#050505]/95 px-3 py-2.5 font-mono text-xs text-emerald-200">
                  {formatSafeQrDisplay(qrPayload)}
                </p>

                <p className="mt-2 text-xs text-neutral-400">
                  Decoded links are never opened automatically. Click &ldquo;Scan QR Code&rdquo; below to run a full threat analysis.
                </p>
              </div>
            ) : qrSource === 'upload' ? (
              <div
                onDragOver={(e) => {
                  e.preventDefault();
                  if (!isScanning) setIsDraggingQr(true);
                }}
                onDragLeave={() => setIsDraggingQr(false)}
                onDrop={handleQrDrop}
                onClick={() => {
                  if (!isScanning) qrFileInputRef.current?.click();
                }}
                role="button"
                tabIndex={0}
                onKeyDown={(e) => {
                  if ((e.key === 'Enter' || e.key === ' ') && !isScanning) {
                    e.preventDefault();
                    qrFileInputRef.current?.click();
                  }
                }}
                aria-label="Drop or select a QR code image to inspect safely"
                className={`flex cursor-pointer flex-col items-center justify-center gap-2 rounded-lg border border-dashed px-6 py-9 text-center transition-colors ${
                  isDraggingQr
                    ? 'border-emerald-400 bg-emerald-950/20'
                    : 'border-emerald-500/30 bg-[#050505]/80 hover:border-emerald-400/60 hover:bg-[#080808]'
                }`}
              >
                <div className="flex h-11 w-11 items-center justify-center rounded-lg border border-emerald-500/25 bg-emerald-500/10 text-emerald-300">
                  <QrCode className="h-5 w-5" aria-hidden="true" />
                </div>
                <p className="text-sm font-medium text-neutral-200">
                  Drop a QR code screenshot here or click to browse
                </p>
                <p className="text-xs text-neutral-400">
                  Decoded safely offline in your browser · Extracted links are never auto-opened
                </p>
              </div>
            ) : (
              <div className="overflow-hidden rounded-lg border border-emerald-500/25 bg-[#050505]">
                <div className="relative aspect-video max-h-72 w-full bg-[#050505]">
                  <video
                    ref={videoRef}
                    playsInline
                    muted
                    className="h-full w-full object-cover"
                  />
                  <canvas ref={canvasRef} className="hidden" />
                  {!cameraActive && !qrError && (
                    <div className="absolute inset-0 flex items-center justify-center text-sm text-neutral-400">
                      Starting camera preview...
                    </div>
                  )}
                </div>
              </div>
            )}

            {qrError && (
              <div
                role="alert"
                className="flex items-start gap-2 rounded-lg border border-red-500/40 bg-red-950/30 px-3.5 py-2.5 text-xs text-red-200"
              >
                <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-400" aria-hidden="true" />
                <span>{qrError}</span>
              </div>
            )}
          </div>
        )}

        {/* Validation Error Alert */}
        {validationError && (
          <div
            role="alert"
            className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-red-500/40 bg-red-950/30 px-3.5 py-2.5 text-sm text-red-200"
          >
            <div className="flex items-start gap-2">
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-400" aria-hidden="true" />
              <span>{validationError}</span>
            </div>
            {scanMode === 'url' && canPrependProtocol && (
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
            className="inline-flex w-full items-center justify-center gap-2 rounded-lg bg-emerald-500 px-6 py-3 text-sm font-semibold text-neutral-950 transition-colors hover:bg-emerald-400 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-emerald-400 disabled:cursor-not-allowed disabled:opacity-70 whitespace-nowrap shrink-0 sm:w-auto sm:min-w-[176px]"
          >
            {isScanning ? (
              <>
                <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                <span>Scanning...</span>
              </>
            ) : (
              <>
                <SearchCheck className="h-4 w-4" aria-hidden="true" />
                <span>{scanButtonLabel}</span>
              </>
            )}
          </button>
        </div>
      </form>
    </section>
  );
}
