import React, { useEffect, useState } from 'react';
import {
  AlertCircle,
  Clock,
  Cpu,
  Globe,
  Link2,
  ShieldCheck,
} from 'lucide-react';
import { HistoryDrawer } from './components/HistoryDrawer';
import { QrScannerModal } from './components/QrScannerModal';
import { ResultsDashboard } from './components/ResultsDashboard';
import { ScannerForm } from './components/ScannerForm';
import type {
  Layer1Result,
  Layer2Result,
  SamplePreset,
  ScanRecord,
} from './types/scanner';
import { runLayer1Heuristics, validateUrlInput } from './utils/heuristics';
import {
  clearScanHistory,
  deleteScanRecord,
  loadScanHistory,
  saveScanRecord,
} from './utils/historyStorage';

export default function App() {
  const [urlInput, setUrlInput] = useState('');
  const [messageInput, setMessageInput] = useState('');
  const [validationError, setValidationError] = useState<string | null>(null);
  const [canPrependProtocol, setCanPrependProtocol] = useState(false);

  const [isScanning, setIsScanning] = useState(false);
  const [apiError, setApiError] = useState<string | null>(null);

  const [activeLayer1, setActiveLayer1] = useState<Layer1Result | null>(null);
  const [activeLayer2, setActiveLayer2] = useState<Layer2Result | null>(null);
  const [activeTimestamp, setActiveTimestamp] = useState<string | undefined>(undefined);

  const [history, setHistory] = useState<ScanRecord[]>([]);
  const [isHistoryOpen, setIsHistoryOpen] = useState(false);
  const [isQrModalOpen, setIsQrModalOpen] = useState(false);

  useEffect(() => {
    setHistory(loadScanHistory());
  }, []);

  const executeScan = async (targetUrl: string, targetMessage: string) => {
    const validation = validateUrlInput(targetUrl);
    if (!validation.valid) {
      setValidationError(validation.error || 'Please enter a valid URL.');
      setCanPrependProtocol(Boolean(validation.canPrependProtocol));
      return;
    }

    setValidationError(null);
    setCanPrependProtocol(false);
    setApiError(null);

    const layer1 = runLayer1Heuristics(targetUrl);
    setActiveLayer1(layer1);
    setActiveLayer2(null);
    setActiveTimestamp(undefined);
    setIsScanning(true);

    try {
      const response = await fetch('/api/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          url: layer1.normalizedUrl,
          message: targetMessage.trim(),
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
          },
        }),
      });

      const payload = (await response.json()) as Layer2Result & { error?: string };
      if (!response.ok) {
        throw new Error(payload.error || 'Threat analysis failed. Please try again.');
      }

      const timestamp = new Date().toISOString();
      setActiveLayer2(payload);
      setActiveTimestamp(timestamp);

      const record: ScanRecord = {
        id: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
        timestamp,
        url: layer1.normalizedUrl,
        message: targetMessage.trim(),
        layer1,
        layer2: payload,
      };
      setHistory(saveScanRecord(record));
    } catch (err) {
      const msg =
        err instanceof Error
          ? err.message
          : 'Unable to reach the threat analysis service. Please try again.';
      setApiError(msg);
      setActiveLayer2(null);
    } finally {
      setIsScanning(false);
    }
  };

  const handleFormSubmit = (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    void executeScan(urlInput, messageInput);
  };

  const handleUrlChange = (value: string) => {
    setUrlInput(value);
    if (validationError) {
      setValidationError(null);
      setCanPrependProtocol(false);
    }
  };

  const handlePrependProtocol = (scheme: 'https://' | 'http://') => {
    const cleaned = urlInput.trim();
    const updated = `${scheme}${cleaned}`;
    setUrlInput(updated);
    setValidationError(null);
    setCanPrependProtocol(false);
  };

  const handleSelectSample = (preset: SamplePreset) => {
    setUrlInput(preset.url);
    setMessageInput(preset.message);
    setValidationError(null);
    setCanPrependProtocol(false);
    void executeScan(preset.url, preset.message);
  };

  const handleExtractQrUrl = (extractedUrl: string, autoScan: boolean) => {
    setUrlInput(extractedUrl);
    setValidationError(null);
    setCanPrependProtocol(false);
    if (autoScan) {
      void executeScan(extractedUrl, messageInput);
    }
  };

  const handleClearAll = () => {
    setUrlInput('');
    setMessageInput('');
    setValidationError(null);
    setCanPrependProtocol(false);
    setApiError(null);
    setActiveLayer1(null);
    setActiveLayer2(null);
    setActiveTimestamp(undefined);
  };

  const handleSelectHistoryRecord = (record: ScanRecord) => {
    setUrlInput(record.url);
    setMessageInput(record.message);
    setValidationError(null);
    setCanPrependProtocol(false);
    setApiError(null);
    setActiveLayer1(record.layer1);
    setActiveLayer2(record.layer2);
    setActiveTimestamp(record.timestamp);
  };

  return (
    <div className="min-h-screen bg-slate-900 text-slate-100 flex flex-col">
      {/* Clean 3-Zone Top Navigation Bar */}
      <header className="border-b border-slate-800 bg-slate-900/95">
        <div className="mx-auto flex max-w-6xl items-center justify-between gap-8 px-6 py-4">
          {/* Zone 1: Brand Wordmark */}
          <a
            href="#scanner"
            className="inline-flex items-center gap-2.5 font-display text-lg font-bold tracking-tight text-slate-100 whitespace-nowrap shrink-0"
          >
            <ShieldCheck className="h-5 w-5 text-emerald-400" aria-hidden="true" />
            <span>SafeLink AI</span>
          </a>

          {/* Zone 2: Concise Single-Line Links */}
          <nav
            aria-label="Primary Navigation"
            className="hidden md:flex items-center gap-7 text-sm font-medium text-slate-300"
          >
            <a
              href="#scanner"
              className="transition-colors hover:text-cyan-300 whitespace-nowrap shrink-0"
            >
              Link Scanner
            </a>
            <a
              href="#how-it-works"
              className="transition-colors hover:text-cyan-300 whitespace-nowrap shrink-0"
            >
              Detection Layers
            </a>
            <a
              href="#bilingual-guide"
              className="transition-colors hover:text-cyan-300 whitespace-nowrap shrink-0"
            >
              Bilingual Guide
            </a>
          </nav>

          {/* Zone 3: 1 Primary Action (History Drawer Trigger) */}
          <button
            type="button"
            onClick={() => setIsHistoryOpen(true)}
            className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-800/80 px-3.5 py-2 text-xs font-medium text-slate-200 transition-colors hover:border-cyan-500/50 hover:bg-slate-800 whitespace-nowrap shrink-0"
          >
            <Clock className="h-3.5 w-3.5 text-cyan-400" aria-hidden="true" />
            <span>History</span>
            <span className="font-mono text-cyan-300 tabular-nums">({history.length})</span>
          </button>
        </div>
      </header>

      {/* Main Workspace */}
      <main className="mx-auto w-full max-w-5xl flex-1 px-6 py-10 space-y-8">
        {/* Hero Title & Subtitle */}
        <div className="max-w-3xl space-y-3">
          <h1 className="font-display text-3xl font-bold tracking-tight text-slate-50 sm:text-4xl text-balance">
            SafeLink AI - Phishing &amp; Scam Detector
          </h1>
          <p className="text-base leading-relaxed text-slate-300">
            Inspect suspicious links, SMS alerts, WhatsApp messages, and QR codes before you click.
            Combines instant URL heuristics with AI threat analysis in English and සිංහල.
          </p>
        </div>

        {/* Input & Sample Presets */}
        <ScannerForm
          url={urlInput}
          message={messageInput}
          isScanning={isScanning}
          validationError={validationError}
          canPrependProtocol={canPrependProtocol}
          onUrlChange={handleUrlChange}
          onMessageChange={setMessageInput}
          onPrependProtocol={handlePrependProtocol}
          onScan={handleFormSubmit}
          onSelectSample={handleSelectSample}
          onOpenQrModal={() => setIsQrModalOpen(true)}
          onClearAll={handleClearAll}
        />

        {/* Server / API Error Banner */}
        {apiError && (
          <div
            role="alert"
            className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-red-500/40 bg-red-950/30 p-5 text-sm text-red-200"
          >
            <div className="flex items-start gap-3">
              <AlertCircle className="mt-0.5 h-5 w-5 shrink-0 text-red-400" aria-hidden="true" />
              <div>
                <p className="font-semibold text-red-100">AI Analysis Error</p>
                <p className="mt-1 text-red-200/90">{apiError}</p>
              </div>
            </div>
            <button
              type="button"
              onClick={() => handleFormSubmit()}
              className="rounded-lg border border-red-400/40 bg-red-950/60 px-3.5 py-2 text-xs font-medium text-red-100 transition-colors hover:bg-red-900/60 whitespace-nowrap"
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
          />
        )}

        {/* Detection Architecture Overview (Shown clearly for reference & zero-state clarity) */}
        <section
          id="how-it-works"
          aria-label="How Dual-Layer Detection Works"
          className="border-t border-slate-800 pt-8"
        >
          <h2 className="font-display text-lg font-semibold text-slate-100">
            How Dual-Layer Protection Works
          </h2>
          <div className="mt-5 grid grid-cols-1 gap-6 md:grid-cols-3">
            <div className="space-y-2 border-b border-slate-800 pb-5 md:border-b-0 md:pb-0">
              <div className="flex items-center gap-2 text-sm font-semibold text-cyan-300">
                <Link2 className="h-4 w-4 shrink-0" aria-hidden="true" />
                <span>Layer 1: Instant URL Heuristics</span>
              </div>
              <p className="text-sm leading-relaxed text-slate-400">
                Checks unencrypted <span className="font-mono text-slate-300">http://</span> links,
                raw IP hosts, <span className="font-mono text-slate-300">@</span> masking tricks,
                deep subdomains, URL shorteners, and high-abuse TLDs immediately in your browser.
              </p>
            </div>

            <div className="space-y-2 border-b border-slate-800 pb-5 md:border-b-0 md:pb-0">
              <div className="flex items-center gap-2 text-sm font-semibold text-emerald-300">
                <Cpu className="h-4 w-4 shrink-0" aria-hidden="true" />
                <span>Layer 2: AI Scam Analyst</span>
              </div>
              <p className="text-sm leading-relaxed text-slate-400">
                Evaluates brand lookalikes, fake Sri Lankan &amp; global bank alerts, courier
                customs-fee traps, and urgency language to assign an objective 0–100 risk score.
              </p>
            </div>

            <div className="space-y-2">
              <div className="flex items-center gap-2 text-sm font-semibold text-slate-200">
                <Globe className="h-4 w-4 shrink-0 text-cyan-300" aria-hidden="true" />
                <span>Bilingual Family Protection</span>
              </div>
              <p className="text-sm leading-relaxed text-slate-400">
                Delivers plain-language English &amp; Sinhala (සිංහල) advice together, plus
                defanged links and ready-to-forward WhatsApp warnings to protect family members.
              </p>
            </div>
          </div>
        </section>
      </main>

      {/* Quiet Footer */}
      <footer className="border-t border-slate-800/80 bg-slate-900">
        <div className="mx-auto flex max-w-5xl flex-col items-start justify-between gap-2 px-6 py-5 text-xs text-slate-400 sm:flex-row sm:items-center">
          <span>SafeLink AI · Dual-Layer Phishing &amp; Scam Inspection</span>
          <span>Never share OTP codes, PINs, or card CVVs through unverified links.</span>
        </div>
      </footer>

      {/* QR Code Scanner Modal */}
      <QrScannerModal
        isOpen={isQrModalOpen}
        onClose={() => setIsQrModalOpen(false)}
        onExtractUrl={handleExtractQrUrl}
      />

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
