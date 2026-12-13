import React, { useEffect } from 'react';
import { Code2, Globe, ShieldCheck, Terminal, X } from 'lucide-react';

interface AboutDeveloperModalProps {
  isOpen: boolean;
  onClose: () => void;
}

export function AboutDeveloperModal({ isOpen, onClose }: AboutDeveloperModalProps) {
  useEffect(() => {
    if (!isOpen) return;
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        onClose();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isOpen, onClose]);

  if (!isOpen) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 p-4 backdrop-blur-sm"
      role="dialog"
      aria-modal="true"
      aria-labelledby="about-developer-title"
      onClick={onClose}
    >
      <div
        className="w-full max-w-lg rounded-xl border border-emerald-500/30 bg-[#0d0d0d] shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Modal Header */}
        <div className="flex items-center justify-between gap-4 border-b border-emerald-500/20 px-6 py-4">
          <div className="flex items-center gap-2.5">
            <Terminal className="h-5 w-5 text-emerald-400" aria-hidden="true" />
            <h2
              id="about-developer-title"
              className="font-display text-lg font-semibold text-neutral-100"
            >
              About Developer
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg p-1.5 text-neutral-400 transition-colors hover:bg-neutral-800 hover:text-neutral-100"
            aria-label="Close About Developer modal"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        {/* Body */}
        <div className="space-y-5 p-6">
          <div className="flex items-center gap-4">
            <div className="flex h-14 w-14 shrink-0 items-center justify-center rounded-xl border border-emerald-400/40 bg-[#050505] shadow-[0_0_20px_rgba(16,185,129,0.2)]">
              <ShieldCheck className="h-7 w-7 text-emerald-400" aria-hidden="true" />
            </div>
            <div className="min-w-0">
              <h3 className="font-display text-xl font-bold text-white">Senupama</h3>
              <p className="text-sm font-medium text-emerald-400">
                Creator &amp; Cybersecurity Researcher
              </p>
            </div>
          </div>

          <p className="text-sm leading-relaxed text-neutral-300">
            Senupama is the independent cybersecurity researcher and software engineer behind{' '}
            <span className="font-semibold text-neutral-100">SafeLink AI</span>. Designed to help
            everyday users and families spot phishing links, spoofed bank alerts, and social
            engineering traps before clicking, SafeLink AI pairs instant browser-side URL
            heuristics with multimodal AI threat forensics.
          </p>

          <div className="space-y-3 border-t border-emerald-500/20 pt-4">
            <div className="flex items-start gap-3">
              <Code2 className="mt-0.5 h-4 w-4 shrink-0 text-cyan-400" aria-hidden="true" />
              <div className="text-xs leading-relaxed text-neutral-300">
                <span className="font-semibold text-neutral-100">Threat Forensics &amp; Unmasking:</span>{' '}
                Inspects URL structures, traces shortened redirect chains safely, and analyzes scam
                screenshots and QR codes.
              </div>
            </div>

            <div className="flex items-start gap-3">
              <Globe className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" aria-hidden="true" />
              <div className="text-xs leading-relaxed text-neutral-300">
                <span className="font-semibold text-neutral-100">Bilingual Public Safety:</span>{' '}
                Delivers plain-language guidance in English and Sinhala alongside defanged warning
                alerts and exportable security reports.
              </div>
            </div>
          </div>
        </div>

        {/* Modal Footer */}
        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-emerald-500/20 px-6 py-4">
          <span className="text-xs text-neutral-400">
            Engineered &amp; Owned by Senupama · © 2026
          </span>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg border border-emerald-500/30 bg-[#050505] px-4 py-2 text-xs font-medium text-emerald-300 transition-colors hover:border-emerald-400/60 hover:bg-[#141414] whitespace-nowrap"
          >
            Close
          </button>
        </div>
      </div>
    </div>
  );
}
