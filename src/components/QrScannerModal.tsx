import React, { useEffect, useRef, useState } from 'react';
import jsQR from 'jsqr';
import { Camera, ImageUp, QrCode, X, AlertCircle, CheckCircle2 } from 'lucide-react';

interface QrScannerModalProps {
  isOpen: boolean;
  onClose: () => void;
  onExtractUrl: (url: string, autoScan: boolean) => void;
}

function extractUrlFromQrPayload(payload: string): string {
  const trimmed = payload.trim();
  const urlMatch = trimmed.match(/https?:\/\/[^\s]+/i);
  if (urlMatch) {
    return urlMatch[0];
  }
  return trimmed;
}

export function QrScannerModal({ isOpen, onClose, onExtractUrl }: QrScannerModalProps) {
  const [mode, setMode] = useState<'upload' | 'camera'>('upload');
  const [error, setError] = useState<string | null>(null);
  const [decodedText, setDecodedText] = useState<string | null>(null);
  const [cameraActive, setCameraActive] = useState(false);

  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const videoRef = useRef<HTMLVideoElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const streamRef = useRef<MediaStream | null>(null);
  const rafRef = useRef<number | null>(null);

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

  useEffect(() => {
    if (!isOpen) {
      stopCamera();
      setError(null);
      setDecodedText(null);
      setMode('upload');
    }
    return () => {
      stopCamera();
    };
  }, [isOpen]);

  useEffect(() => {
    if (!isOpen || mode !== 'camera') {
      stopCamera();
      return;
    }

    let cancelled = false;

    const startCamera = async () => {
      setError(null);
      setDecodedText(null);

      if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
        setError('Camera access is unavailable in this browser. Upload a QR code image instead.');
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
          setError(
            'Camera permission was denied or no camera was found. You can still upload a QR screenshot below.'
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
            setDecodedText(extractUrlFromQrPayload(code.data));
            stopCamera();
            return;
          }
        }
      }
      rafRef.current = requestAnimationFrame(scanFrame);
    };

    startCamera();

    return () => {
      cancelled = true;
      stopCamera();
    };
  }, [isOpen, mode]);

  const decodeImageFile = (file: File) => {
    setError(null);
    setDecodedText(null);

    if (!file.type.startsWith('image/')) {
      setError('Please select a valid image file (PNG, JPG, or WebP) containing a QR code.');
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
          setError('Could not initialize image decoder.');
          return;
        }
        ctx.drawImage(img, 0, 0);
        const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
        const code = jsQR(imageData.data, imageData.width, imageData.height, {
          inversionAttempts: 'attemptBoth',
        });

        if (code && code.data) {
          setDecodedText(extractUrlFromQrPayload(code.data));
        } else {
          setError('No readable QR code was detected in that image. Try a clearer crop.');
        }
      };
      img.onerror = () => {
        setError('Unable to load the selected image.');
      };
      if (typeof reader.result === 'string') {
        img.src = reader.result;
      }
    };
    reader.readAsDataURL(file);
  };

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (file) {
      decodeImageFile(file);
    }
    e.target.value = '';
  };

  const handleDrop = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    const file = e.dataTransfer.files?.[0];
    if (file) {
      decodeImageFile(file);
    }
  };

  if (!isOpen) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 p-4 backdrop-blur-sm"
      role="dialog"
      aria-modal="true"
      aria-labelledby="qr-modal-title"
    >
      <div className="w-full max-w-lg rounded-xl border border-emerald-500/25 bg-[#0d0d0d] p-6 shadow-2xl">
        <div className="flex items-center justify-between gap-4 border-b border-emerald-500/20 pb-4">
          <div className="flex items-center gap-2.5">
            <QrCode className="h-5 w-5 text-emerald-400" aria-hidden="true" />
            <h2 id="qr-modal-title" className="font-display text-lg font-semibold text-neutral-100">
              QR Code URL Extractor
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg p-1.5 text-neutral-400 transition-colors hover:bg-neutral-800 hover:text-neutral-100 focus-visible:outline-2 focus-visible:outline-emerald-400"
            aria-label="Close QR extractor"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <p className="mt-4 text-sm text-neutral-300">
          Inspect QR codes safely offline in your browser. Extracted links are never opened automatically.
        </p>

        {/* Mode Segmented Switch */}
        <div className="mt-4 grid grid-cols-2 gap-1 rounded-lg border border-emerald-500/20 bg-[#050505] p-1">
          <button
            type="button"
            onClick={() => setMode('upload')}
            className={`flex items-center justify-center gap-2 rounded-md px-3 py-2 text-sm font-medium transition-colors whitespace-nowrap ${
              mode === 'upload'
                ? 'bg-emerald-500/15 text-emerald-300'
                : 'text-neutral-400 hover:text-neutral-200'
            }`}
          >
            <ImageUp className="h-4 w-4" aria-hidden="true" />
            Upload QR Image
          </button>
          <button
            type="button"
            onClick={() => setMode('camera')}
            className={`flex items-center justify-center gap-2 rounded-md px-3 py-2 text-sm font-medium transition-colors whitespace-nowrap ${
              mode === 'camera'
                ? 'bg-emerald-500/15 text-emerald-300'
                : 'text-neutral-400 hover:text-neutral-200'
            }`}
          >
            <Camera className="h-4 w-4" aria-hidden="true" />
            Use Camera
          </button>
        </div>

        <div className="mt-5">
          {mode === 'upload' ? (
            <div
              onDragOver={(e) => e.preventDefault()}
              onDrop={handleDrop}
              onClick={() => fileInputRef.current?.click()}
              className="flex cursor-pointer flex-col items-center justify-center rounded-lg border border-dashed border-emerald-500/30 bg-[#050505]/80 px-6 py-10 text-center transition-colors hover:border-emerald-400/60 hover:bg-[#050505]"
            >
              <ImageUp className="h-8 w-8 text-emerald-400" aria-hidden="true" />
              <p className="mt-3 text-sm font-medium text-neutral-200">
                Drop a QR code screenshot here or click to browse
              </p>
              <p className="mt-1 text-xs text-neutral-400">
                PNG, JPG, or WebP decoded locally on your device
              </p>
              <input
                ref={fileInputRef}
                type="file"
                accept="image/*"
                onChange={handleFileChange}
                className="hidden"
              />
            </div>
          ) : (
            <div className="overflow-hidden rounded-lg border border-emerald-500/20 bg-[#050505]">
              <div className="relative aspect-video w-full bg-[#050505]">
                <video
                  ref={videoRef}
                  playsInline
                  muted
                  className="h-full w-full object-cover"
                />
                <canvas ref={canvasRef} className="hidden" />
                {!cameraActive && !error && (
                  <div className="absolute inset-0 flex items-center justify-center text-sm text-neutral-400">
                    Starting camera preview...
                  </div>
                )}
              </div>
            </div>
          )}
        </div>

        {error && (
          <div className="mt-4 flex items-start gap-2.5 rounded-lg border border-red-500/40 bg-red-950/30 p-3 text-sm text-red-200">
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-400" aria-hidden="true" />
            <span>{error}</span>
          </div>
        )}

        {decodedText && (
          <div className="mt-4 rounded-lg border border-emerald-500/40 bg-emerald-950/20 p-4">
            <div className="flex items-center gap-2 text-sm font-medium text-emerald-300">
              <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span>Extracted QR Content</span>
            </div>
            <p className="mt-2 break-all rounded-md bg-[#050505]/90 px-3 py-2 font-mono text-xs text-neutral-200">
              {decodedText}
            </p>
            <div className="mt-4 flex flex-wrap items-center justify-end gap-2.5">
              <button
                type="button"
                onClick={() => {
                  onExtractUrl(decodedText, false);
                  onClose();
                }}
                className="rounded-lg border border-emerald-500/25 bg-[#050505] px-3.5 py-2 text-xs font-medium text-neutral-200 transition-colors hover:bg-[#141414] whitespace-nowrap"
              >
                Load into Input
              </button>
              <button
                type="button"
                onClick={() => {
                  onExtractUrl(decodedText, true);
                  onClose();
                }}
                className="rounded-lg bg-emerald-500 px-4 py-2 text-xs font-semibold text-neutral-950 transition-colors hover:bg-emerald-400 whitespace-nowrap"
              >
                Load &amp; Scan Now
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
