import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertCircle,
  Clock,
  Cpu,
  Globe,
  Link2,
  ShieldCheck,
} from 'lucide-react';
import { AboutDeveloperModal } from './components/AboutDeveloperModal';
import { BootSplashScreen } from './components/BootSplashScreen';
import { HistoryDrawer } from './components/HistoryDrawer';
import { MatrixRainBackground } from './components/MatrixRainBackground';
import { ResultsDashboard } from './components/ResultsDashboard';
import { ScannerForm } from './components/ScannerForm';
import type {
  Layer1Result,
  Layer2Result,
  SamplePreset,
  ScanInputMode,
  ScanRecord,
} from './types/scanner';
import { runClientFallbackAnalysis } from './utils/clientFallback';
import {
  applyDomainAgeToLayer1,
  createScreenshotOnlyLayer1,
  createTextOnlyLayer1,
  extractFirstUrlFromText,
  runLayer1Heuristics,
  validateUrlInput,
} from './utils/heuristics';
import { fetchDomainAge } from './utils/rdapChecker';
import {
  clearScanHistory,
  deleteScanRecord,
  loadScanHistory,
  saveScanRecord,
} from './utils/historyStorage';

interface UploadedScreenshot {
  base64: string;
  mimeType: string;
  name: string;
  previewUrl: string;
  sizeBytes: number;
}

interface ScanOverride {
  mode: ScanInputMode;
  url?: string;
  message?: string;
  qrPayload?: string;
  screenshot?: UploadedScreenshot | null;
}

const ALLOWED_SCREENSHOT_TYPES = new Set([
  'image/png',
  'image/jpeg',
  'image/webp',
  'image/gif',
]);
const MAX_SCREENSHOT_BYTES = 6 * 1024 * 1024;

export default function App() {
  const [scanMode, setScanMode] = useState<ScanInputMode>('url');
  const [urlInput, setUrlInput] = useState('');
  const [messageInput, setMessageInput] = useState('');
  const [qrPayload, setQrPayload] = useState('');
  const [screenshot, setScreenshot] = useState<UploadedScreenshot | null>(null);

  const [validationError, setValidationError] = useState<string | null>(null);
  const [canPrependProtocol, setCanPrependProtocol] = useState(false);
  const [screenshotError, setScreenshotError] = useState<string | null>(null);

  const [isScanning, setIsScanning] = useState(false);
  const [apiError, setApiError] = useState<string | null>(null);
  const [fallbackNotice, setFallbackNotice] = useState<string | null>(null);

  const [activeLayer1, setActiveLayer1] = useState<Layer1Result | null>(null);
  const [activeLayer2, setActiveLayer2] = useState<Layer2Result | null>(null);
  const [activeTimestamp, setActiveTimestamp] = useState<string | undefined>(undefined);
  const [activeScreenshotName, setActiveScreenshotName] = useState<string | undefined>(undefined);

  const [showBootSplash, setShowBootSplash] = useState(true);
  const [history, setHistory] = useState<ScanRecord[]>([]);
  const [isHistoryOpen, setIsHistoryOpen] = useState(false);
  const [isAboutOpen, setIsAboutOpen] = useState(false);

  const handleBootComplete = useCallback(() => {
    setShowBootSplash(false);
  }, []);

  useEffect(() => {
    setHistory(loadScanHistory());
  }, []);

  const handleModeChange = useCallback(
    (nextMode: ScanInputMode) => {
      if (nextMode === scanMode || isScanning) return;
      setScanMode(nextMode);
      // Strictly isolate one input method per scan by clearing inactive inputs
      setUrlInput('');
      setMessageInput('');
      setQrPayload('');
      setScreenshot(null);
      setScreenshotError(null);
      setValidationError(null);
      setCanPrependProtocol(false);
      setApiError(null);
      setFallbackNotice(null);
    },
    [scanMode, isScanning]
  );

  const executeScan = async (override?: ScanOverride) => {
    const activeMode = override?.mode ?? scanMode;
    let urlToAnalyze = '';
    let messageToAnalyze = '';
    let attachedScreenshot: UploadedScreenshot | null = null;
    let layer1: Layer1Result;

    if (activeMode === 'url') {
      const trimmedUrl = (override?.url ?? urlInput).trim();
      const validation = validateUrlInput(trimmedUrl);
      if (!validation.valid) {
        setValidationError(validation.error || 'Please enter a valid URL.');
        setCanPrependProtocol(Boolean(validation.canPrependProtocol));
        return;
      }
      layer1 = runLayer1Heuristics(trimmedUrl);
      urlToAnalyze = layer1.normalizedUrl;
    } else if (activeMode === 'text') {
      const trimmedMessage = (override?.message ?? messageInput).trim();
      if (trimmedMessage.length < 4) {
        setValidationError('Paste an SMS, WhatsApp, or email message before scanning.');
        setCanPrependProtocol(false);
        return;
      }
      messageToAnalyze = trimmedMessage;
      const embeddedUrl = extractFirstUrlFromText(trimmedMessage);
      if (embeddedUrl) {
        layer1 = { ...runLayer1Heuristics(embeddedUrl), inputMode: 'text' };
        urlToAnalyze = layer1.normalizedUrl;
      } else {
        layer1 = createTextOnlyLayer1(trimmedMessage, 'text');
      }
    } else if (activeMode === 'screenshot') {
      attachedScreenshot = override?.screenshot !== undefined ? override.screenshot : screenshot;
      if (!attachedScreenshot) {
        setValidationError('Upload a scam screenshot image before scanning.');
        setCanPrependProtocol(false);
        return;
      }
      layer1 = createScreenshotOnlyLayer1(attachedScreenshot.name);
    } else {
      // activeMode === 'qr'
      const trimmedQr = (override?.qrPayload ?? qrPayload).trim();
      if (!trimmedQr) {
        setValidationError('Upload a QR code image or scan one with your camera first.');
        setCanPrependProtocol(false);
        return;
      }
      const directUrlCheck = validateUrlInput(trimmedQr);
      if (directUrlCheck.valid) {
        layer1 = { ...runLayer1Heuristics(trimmedQr), inputMode: 'qr' };
        urlToAnalyze = layer1.normalizedUrl;
      } else {
        const embeddedUrl = extractFirstUrlFromText(trimmedQr);
        if (embeddedUrl) {
          layer1 = { ...runLayer1Heuristics(embeddedUrl), inputMode: 'qr' };
          urlToAnalyze = layer1.normalizedUrl;
          messageToAnalyze = trimmedQr;
        } else {
          layer1 = createTextOnlyLayer1(trimmedQr, 'qr');
          messageToAnalyze = trimmedQr;
        }
      }
    }

    setValidationError(null);
    setCanPrependProtocol(false);
    setApiError(null);
    setFallbackNotice(null);

    setActiveLayer1(layer1);
    setActiveLayer2(null);
    setActiveTimestamp(undefined);
    setActiveScreenshotName(attachedScreenshot?.name);
    setIsScanning(true);

    try {
      if (urlToAnalyze) {
        const domainAge = await fetchDomainAge(urlToAnalyze);
        layer1 = applyDomainAgeToLayer1(layer1, domainAge);
        setActiveLayer1(layer1);
      }

      let payload: (Layer2Result & { error?: string }) | null = null;
      let shouldUseFallback = false;
      let fallbackMode: 'preview' | 'ai-fallback' = 'preview';
      let fallbackReason: string | undefined;
      let serverRedirectTrace: Layer2Result['redirectTrace'];
      let serverDomainAge: Layer2Result['domainAge'];

      const clientController = new AbortController();
      const clientTimer = setTimeout(() => clientController.abort(), 45000);

      try {
        const response = await fetch('/api/analyze', {
          method: 'POST',
          signal: clientController.signal,
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            url: urlToAnalyze,
            message: messageToAnalyze,
            imageBase64: attachedScreenshot ? attachedScreenshot.base64 : undefined,
            imageMimeType: attachedScreenshot ? attachedScreenshot.mimeType : undefined,
            layer1: {
              protocol: layer1.protocol,
              hostname: layer1.hostname,
              tld: layer1.tld,
              subdomainCount: layer1.subdomainCount,
              hasRawIp: layer1.hasRawIp,
              hasAtSymbol: layer1.hasAtSymbol,
              isSuspiciousTld: layer1.isSuspiciousTld,
              isUrlShortener: layer1.isUrlShortener,
              isHttpOnly: layer1.isHttpOnly,
              hasExcessiveSubdomains: layer1.hasExcessiveSubdomains,
              flagsTriggered: layer1.flagsTriggered,
              defangedUrl: layer1.defangedUrl,
              domainAge: layer1.domainAge,
            },
          }),
        });

        const contentType = response.headers.get('content-type');
        const isMissingApiEndpoint =
          response.status === 404 ||
          response.status === 405 ||
          !contentType ||
          !contentType.includes('application/json');

        if (isMissingApiEndpoint) {
          shouldUseFallback = true;
          fallbackMode = 'preview';
        } else {
          const parsedPayload = (await response.json()) as Layer2Result & { error?: string };
          serverRedirectTrace = parsedPayload.redirectTrace;
          serverDomainAge = parsedPayload.domainAge;

          if (!response.ok) {
            shouldUseFallback = true;
            fallbackMode = 'ai-fallback';
            fallbackReason =
              parsedPayload.error ||
              `AI analysis returned status ${response.status}; switched to Fallback System.`;
          } else {
            payload = parsedPayload;
          }
        }
      } catch (fetchErr) {
        shouldUseFallback = true;
        if (fetchErr instanceof TypeError) {
          fallbackMode = 'preview';
        } else {
          fallbackMode = 'ai-fallback';
          fallbackReason =
            fetchErr instanceof Error && fetchErr.name === 'AbortError'
              ? 'AI analysis request timed out; switched to Fallback System.'
              : fetchErr instanceof Error
                ? fetchErr.message
                : 'AI analysis encountered an error; switched to Fallback System.';
        }
      } finally {
        clearTimeout(clientTimer);
      }

      if (
        serverDomainAge &&
        serverDomainAge.status !== 'UNAVAILABLE' &&
        (!layer1.domainAge || layer1.domainAge.status === 'UNAVAILABLE')
      ) {
        layer1 = applyDomainAgeToLayer1(layer1, serverDomainAge);
        setActiveLayer1(layer1);
      }

      if (shouldUseFallback || !payload) {
        payload = runClientFallbackAnalysis({
          url: urlToAnalyze,
          message: messageToAnalyze,
          layer1,
          hasScreenshot: Boolean(attachedScreenshot),
          redirectTrace: serverRedirectTrace,
          fallbackReason,
          mode: fallbackMode,
        });
        if (fallbackMode === 'ai-fallback' && fallbackReason) {
          setFallbackNotice(fallbackReason);
        }
      }

      let finalLayer1 = layer1;
      if (layer1.isScreenshotOnly && payload.extractedUrl) {
        const extractedCheck = validateUrlInput(payload.extractedUrl);
        if (extractedCheck.valid) {
          finalLayer1 = { ...runLayer1Heuristics(payload.extractedUrl), inputMode: 'screenshot' };
          if (payload.domainAge && payload.domainAge.status !== 'UNAVAILABLE') {
            finalLayer1 = applyDomainAgeToLayer1(finalLayer1, payload.domainAge);
          } else {
            const extractedDomainAge = await fetchDomainAge(finalLayer1.normalizedUrl);
            finalLayer1 = applyDomainAgeToLayer1(finalLayer1, extractedDomainAge);
          }
          setActiveLayer1(finalLayer1);
        }
      } else if (
        payload.domainAge &&
        payload.domainAge.status !== 'UNAVAILABLE' &&
        (!finalLayer1.domainAge || finalLayer1.domainAge.status === 'UNAVAILABLE')
      ) {
        finalLayer1 = applyDomainAgeToLayer1(finalLayer1, payload.domainAge);
        setActiveLayer1(finalLayer1);
      }

      const timestamp = new Date().toISOString();
      setActiveLayer2(payload);
      setActiveTimestamp(timestamp);

      const record: ScanRecord = {
        id: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
        timestamp,
        url:
          finalLayer1.normalizedUrl ||
          (attachedScreenshot
            ? `Screenshot: ${attachedScreenshot.name}`
            : finalLayer1.defangedUrl),
        message: messageToAnalyze,
        screenshotName: attachedScreenshot?.name,
        layer1: finalLayer1,
        layer2: payload,
      };
      setHistory(saveScanRecord(record));
    } catch (err) {
      const fallbackMsg =
        err instanceof Error
          ? err.message
          : 'AI threat analysis encountered an unexpected error.';
      const fallbackPayload = runClientFallbackAnalysis({
        url: urlToAnalyze,
        message: messageToAnalyze,
        layer1,
        hasScreenshot: Boolean(attachedScreenshot),
        fallbackReason: fallbackMsg,
        mode: 'ai-fallback',
      });
      setFallbackNotice(fallbackMsg);
      setActiveLayer2(fallbackPayload);
      setActiveTimestamp(new Date().toISOString());
    } finally {
      setIsScanning(false);
    }
  };

  const handleFormSubmit = (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    void executeScan();
  };

  const handleUrlChange = (value: string) => {
    setUrlInput(value);
    if (validationError) {
      setValidationError(null);
      setCanPrependProtocol(false);
    }
  };

  const handleMessageChange = (value: string) => {
    setMessageInput(value);
    if (validationError) {
      setValidationError(null);
      setCanPrependProtocol(false);
    }
  };

  const handleQrPayloadChange = useCallback((payload: string) => {
    setQrPayload(payload);
    setValidationError(null);
    setCanPrependProtocol(false);
  }, []);

  const handlePrependProtocol = (scheme: 'https://' | 'http://') => {
    const cleaned = urlInput.trim();
    const updated = `${scheme}${cleaned}`;
    setUrlInput(updated);
    setValidationError(null);
    setCanPrependProtocol(false);
  };

  const handleScreenshotSelect = (file: File) => {
    setScreenshotError(null);
    const mimeType = file.type.toLowerCase();
    if (!ALLOWED_SCREENSHOT_TYPES.has(mimeType)) {
      setScreenshotError('Unsupported file format. Please upload a PNG, JPG, WebP, or GIF image.');
      return;
    }
    if (file.size > MAX_SCREENSHOT_BYTES) {
      setScreenshotError('Screenshot file is too large. Maximum size is 6 MB.');
      return;
    }

    const reader = new FileReader();
    reader.onload = () => {
      const dataUrl = typeof reader.result === 'string' ? reader.result : '';
      const commaIdx = dataUrl.indexOf(',');
      if (commaIdx === -1) {
        setScreenshotError('Could not read the selected image file.');
        return;
      }
      const cleanBase64 = dataUrl.slice(commaIdx + 1);
      setScreenshot({
        base64: cleanBase64,
        mimeType,
        name: file.name,
        previewUrl: dataUrl,
        sizeBytes: file.size,
      });
      setValidationError(null);
      setCanPrependProtocol(false);
    };
    reader.onerror = () => {
      setScreenshotError('Failed to read the selected screenshot.');
    };
    reader.readAsDataURL(file);
  };

  const handleClearScreenshot = () => {
    setScreenshot(null);
    setScreenshotError(null);
  };

  const handleSelectSample = (preset: SamplePreset) => {
    setScanMode(preset.mode);
    setUrlInput(preset.mode === 'url' ? preset.url : '');
    setMessageInput(preset.mode === 'text' ? preset.message : '');
    setQrPayload('');
    setScreenshot(null);
    setScreenshotError(null);
    setValidationError(null);
    setCanPrependProtocol(false);
    void executeScan({
      mode: preset.mode,
      url: preset.mode === 'url' ? preset.url : '',
      message: preset.mode === 'text' ? preset.message : '',
      qrPayload: '',
      screenshot: null,
    });
  };

  const handleClearAll = () => {
    setUrlInput('');
    setMessageInput('');
    setQrPayload('');
    setScreenshot(null);
    setScreenshotError(null);
    setValidationError(null);
    setCanPrependProtocol(false);
    setApiError(null);
    setFallbackNotice(null);
    setActiveLayer1(null);
    setActiveLayer2(null);
    setActiveTimestamp(undefined);
    setActiveScreenshotName(undefined);
  };

  const handleSelectHistoryRecord = (record: ScanRecord) => {
    const inferredMode: ScanInputMode =
      record.layer1.inputMode ??
      (record.layer1.isScreenshotOnly
        ? 'screenshot'
        : record.layer1.isTextOnly
          ? 'text'
          : 'url');

    setScanMode(inferredMode);
    setUrlInput(inferredMode === 'url' ? record.layer1.normalizedUrl || record.url : '');
    setMessageInput(inferredMode === 'text' ? record.message : '');
    setQrPayload(
      inferredMode === 'qr' ? record.layer1.normalizedUrl || record.message || record.url : ''
    );
    setScreenshot(null);
    setScreenshotError(null);
    setValidationError(null);
    setCanPrependProtocol(false);
    setApiError(null);
    setFallbackNotice(record.layer2.fallbackReason || null);
    setActiveLayer1(record.layer1);
    setActiveLayer2(record.layer2);
    setActiveTimestamp(record.timestamp);
    setActiveScreenshotName(record.screenshotName);
  };

  return (
    <div className="relative min-h-screen overflow-x-clip bg-[#050505] text-neutral-100 flex flex-col">
      {showBootSplash && <BootSplashScreen onComplete={handleBootComplete} />}
      <MatrixRainBackground />

      {/* Clean 3-Zone Top Navigation Bar */}
      <header className="relative z-10 border-b border-emerald-500/20 bg-[#050505]/80 backdrop-blur-sm">
        <div className="mx-auto flex max-w-6xl items-center justify-between gap-4 px-4 py-4 sm:gap-8 sm:px-6">
          {/* Zone 1: Brand Wordmark */}
          <a
            href="#scanner"
            className="inline-flex items-center gap-2 font-display text-base font-bold tracking-tight text-neutral-100 whitespace-nowrap shrink-0 sm:gap-2.5 sm:text-lg"
          >
            <ShieldCheck className="h-5 w-5 text-emerald-400" aria-hidden="true" />
            <span>SafeLink AI</span>
          </a>

          {/* Zone 2: Concise Single-Line Links */}
          <nav
            aria-label="Primary Navigation"
            className="hidden md:flex items-center gap-7 text-sm font-medium text-neutral-300"
          >
            <a
              href="#scanner"
              className="transition-colors hover:text-emerald-400 whitespace-nowrap shrink-0"
            >
              Link Scanner
            </a>
            <a
              href="#how-it-works"
              className="transition-colors hover:text-emerald-400 whitespace-nowrap shrink-0"
            >
              Detection Layers
            </a>
            <a
              href="#bilingual-guide"
              className="transition-colors hover:text-emerald-400 whitespace-nowrap shrink-0"
            >
              Bilingual Guide
            </a>
            <button
              type="button"
              onClick={() => setIsAboutOpen(true)}
              className="transition-colors hover:text-emerald-400 whitespace-nowrap shrink-0"
            >
              About Developer
            </button>
          </nav>

          {/* Zone 3: Primary Action (+ mobile About access) */}
          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => setIsAboutOpen(true)}
              className="md:hidden px-2.5 py-2 text-xs font-medium text-neutral-300 transition-colors hover:text-emerald-400 whitespace-nowrap shrink-0"
            >
              About
            </button>
            <button
              type="button"
              onClick={() => setIsHistoryOpen(true)}
              className="inline-flex items-center gap-2 rounded-lg border border-emerald-500/30 bg-[#0d0d0d]/90 px-3.5 py-2 text-xs font-medium text-neutral-200 transition-colors hover:border-emerald-400/60 hover:bg-[#141414] whitespace-nowrap shrink-0"
            >
              <Clock className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
              <span>History</span>
              <span className="font-mono text-emerald-400 tabular-nums">({history.length})</span>
            </button>
          </div>
        </div>
      </header>

      {/* Main Workspace */}
      <main className="relative z-10 mx-auto w-full max-w-5xl flex-1 px-4 py-8 space-y-6 sm:px-6 sm:py-10 sm:space-y-8">
        {/* Hero Title & Subtitle */}
        <div className="max-w-3xl space-y-3">
          <h1 className="font-display text-3xl font-bold tracking-tight text-white sm:text-4xl text-balance">
            SafeLink AI - Phishing &amp; Scam Detector
          </h1>
          <p className="text-base leading-relaxed text-neutral-300">
            Inspect suspicious links, SMS or WhatsApp messages, scam screenshots, and QR codes
            before you click. Combines instant URL heuristics, live RDAP domain age, redirect
            unmasking, and AI threat analysis in English and සිංහල.
          </p>
        </div>

        {/* Dedicated Single-Mode Scanner Form */}
        <ScannerForm
          scanMode={scanMode}
          url={urlInput}
          message={messageInput}
          qrPayload={qrPayload}
          isScanning={isScanning}
          validationError={validationError}
          canPrependProtocol={canPrependProtocol}
          screenshot={screenshot}
          screenshotError={screenshotError}
          onModeChange={handleModeChange}
          onUrlChange={handleUrlChange}
          onMessageChange={handleMessageChange}
          onQrPayloadChange={handleQrPayloadChange}
          onPrependProtocol={handlePrependProtocol}
          onScreenshotSelect={handleScreenshotSelect}
          onClearScreenshot={handleClearScreenshot}
          onScan={handleFormSubmit}
          onSelectSample={handleSelectSample}
          onClearAll={handleClearAll}
        />

        {/* Fallback System Notice Banner (when Gemini 3.5 & Gemini 4 Hydrogen both fail) */}
        {fallbackNotice && (
          <div
            role="status"
            className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-amber-500/40 bg-[#0d0d0d]/90 backdrop-blur-sm p-4 sm:p-5 text-sm text-amber-200"
          >
            <div className="flex min-w-0 flex-1 items-start gap-3">
              <AlertCircle className="mt-0.5 h-5 w-5 shrink-0 text-amber-400" aria-hidden="true" />
              <div className="min-w-0 flex-1">
                <p className="font-semibold text-amber-100">
                  Fallback System Active (AI Cloud Analysis Unavailable)
                </p>
                <p className="mt-1 break-words [overflow-wrap:anywhere] text-xs text-amber-200/85">
                  {fallbackNotice} Results below were generated automatically by SafeLink&apos;s local
                  heuristic, RDAP, and redirect fallback system.
                </p>
              </div>
            </div>
            <button
              type="button"
              onClick={() => handleFormSubmit()}
              className="rounded-lg border border-amber-500/40 bg-[#050505]/90 px-3.5 py-2 text-xs font-medium text-amber-100 transition-colors hover:bg-amber-950/60 whitespace-nowrap"
            >
              Retry AI Scan
            </button>
          </div>
        )}

        {/* Server / API Error Banner */}
        {apiError && (
          <div
            role="alert"
            className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-red-500/40 bg-[#0d0d0d]/90 backdrop-blur-sm p-4 sm:p-5 text-sm text-red-200"
          >
            <div className="flex min-w-0 flex-1 items-start gap-3">
              <AlertCircle className="mt-0.5 h-5 w-5 shrink-0 text-red-400" aria-hidden="true" />
              <div className="min-w-0 flex-1">
                <p className="font-semibold text-red-100">AI Analysis Error</p>
                <p className="mt-1 break-words [overflow-wrap:anywhere] text-red-200/90">{apiError}</p>
              </div>
            </div>
            <button
              type="button"
              onClick={() => handleFormSubmit()}
              className="rounded-lg border border-red-500/40 bg-[#050505]/90 px-3.5 py-2 text-xs font-medium text-red-100 transition-colors hover:bg-red-950/60 whitespace-nowrap"
            >
              Retry Scan
            </button>
          </div>
        )}

        {/* Active Results Dashboard */}
        {activeLayer1 && (
          <ResultsDashboard
            layer1={activeLayer1}
            layer2={activeLayer2}
            isLoadingLayer2={isScanning}
            scannedAt={activeTimestamp}
            screenshotName={activeScreenshotName}
          />
        )}

        {/* Detection Architecture Overview */}
        <section
          id="how-it-works"
          aria-label="How Dual-Layer Detection Works"
          className="rounded-xl border border-emerald-500/20 bg-[#0d0d0d]/80 backdrop-blur-sm p-5 sm:p-6 md:p-7"
        >
          <h2 className="font-display text-lg font-semibold text-neutral-100">
            How Dual-Layer Protection Works
          </h2>
          <div className="mt-5 grid grid-cols-1 gap-6 md:grid-cols-3">
            <div className="space-y-2 border-b border-emerald-500/15 pb-5 md:border-b-0 md:pb-0">
              <div className="flex items-center gap-2 text-sm font-semibold text-cyan-300">
                <Link2 className="h-4 w-4 shrink-0" aria-hidden="true" />
                <span>Layer 1: Instant URL Heuristics</span>
              </div>
              <p className="text-sm leading-relaxed text-neutral-400">
                Checks unencrypted <span className="font-mono text-neutral-200">http://</span> links,
                raw IP hosts, <span className="font-mono text-neutral-200">@</span> masking tricks,
                deep subdomains, URL shorteners, and high-abuse TLDs immediately in your browser.
              </p>
            </div>

            <div className="space-y-2 border-b border-emerald-500/15 pb-5 md:border-b-0 md:pb-0">
              <div className="flex items-center gap-2 text-sm font-semibold text-emerald-400">
                <Cpu className="h-4 w-4 shrink-0" aria-hidden="true" />
                <span>Layer 2: AI Scam Analyst</span>
              </div>
              <p className="text-sm leading-relaxed text-neutral-400">
                Evaluates brand lookalikes, fake Sri Lankan &amp; global bank alerts, courier
                customs-fee traps, and urgency language to assign an objective 0–100 risk score.
              </p>
            </div>

            <div className="space-y-2">
              <div className="flex items-center gap-2 text-sm font-semibold text-neutral-200">
                <Globe className="h-4 w-4 shrink-0 text-emerald-400" aria-hidden="true" />
                <span>Bilingual Family Protection</span>
              </div>
              <p className="text-sm leading-relaxed text-neutral-400">
                Delivers plain-language English &amp; Sinhala (සිංහල) advice together, plus
                defanged links and ready-to-forward WhatsApp warnings to protect family members.
              </p>
            </div>
          </div>
        </section>
      </main>

      {/* Quiet Developer Credit Footer */}
      <footer className="relative z-10 border-t border-emerald-500/20 bg-[#050505]/85 backdrop-blur-sm">
        <div className="mx-auto flex max-w-5xl flex-col items-start justify-between gap-2 px-4 py-5 text-xs text-neutral-400 sm:flex-row sm:items-center sm:px-6">
          <span className="text-neutral-300">
            Engineered &amp; Owned by Senupama | SafeLink AI Threat Intelligence © 2026
          </span>
          <span>Never share OTP codes, PINs, or card CVVs through unverified links.</span>
        </div>
      </footer>

      {/* About Developer Modal */}
      <AboutDeveloperModal isOpen={isAboutOpen} onClose={() => setIsAboutOpen(false)} />

      {/* Local Scan History Drawer */}
      <HistoryDrawer
        isOpen={isHistoryOpen}
        history={history}
        onClose={() => setIsHistoryOpen(false)}
        onSelectRecord={handleSelectHistoryRecord}
        onDeleteRecord={(id) => setHistory(deleteScanRecord(id))}
        onClearAll={() => setHistory(clearScanHistory())}
      />
    </div>
  );
}
