import React, { useEffect, useState } from 'react';
import { ShieldCheck, Terminal } from 'lucide-react';

interface BootSplashScreenProps {
  onComplete: () => void;
}

const BOOT_PHASES = [
  { atMs: 0, text: 'INITIALIZING SAFELINK AI...', targetProgress: 34 },
  { atMs: 460, text: 'LOADING HEURISTIC ENGINE...', targetProgress: 78 },
  { atMs: 1020, text: 'SYSTEM READY', targetProgress: 100 },
] as const;

const TOTAL_BOOT_MS = 1500;
const FADE_DURATION_MS = 300;

export function BootSplashScreen({ onComplete }: BootSplashScreenProps) {
  const [phaseIndex, setPhaseIndex] = useState(0);
  const [typedLength, setTypedLength] = useState(0);
  const [progress, setProgress] = useState(0);
  const [isFadingOut, setIsFadingOut] = useState(false);

  useEffect(() => {
    const prefersReducedMotion =
      typeof window !== 'undefined' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    if (prefersReducedMotion) {
      setPhaseIndex(2);
      setTypedLength(BOOT_PHASES[2].text.length);
      setProgress(100);
      const fadeTimer = window.setTimeout(() => setIsFadingOut(true), 350);
      const doneTimer = window.setTimeout(onComplete, 600);
      return () => {
        window.clearTimeout(fadeTimer);
        window.clearTimeout(doneTimer);
      };
    }

    const startTime = performance.now();
    let rafId = 0;

    const tick = (now: number) => {
      const elapsed = now - startTime;
      const clampedRatio = Math.min(1, elapsed / TOTAL_BOOT_MS);

      // Smoothly ease progress bar from 0 to 100 across 1.5s
      const easedProgress = Math.round((1 - Math.pow(1 - clampedRatio, 2.1)) * 100);
      setProgress(easedProgress);

      let activePhase = 0;
      if (elapsed >= BOOT_PHASES[2].atMs) {
        activePhase = 2;
      } else if (elapsed >= BOOT_PHASES[1].atMs) {
        activePhase = 1;
      }
      setPhaseIndex(activePhase);

      const phaseElapsed = elapsed - BOOT_PHASES[activePhase].atMs;
      const chars = Math.min(
        BOOT_PHASES[activePhase].text.length,
        Math.max(1, Math.floor(phaseElapsed / 14))
      );
      setTypedLength(chars);

      if (elapsed < TOTAL_BOOT_MS) {
        rafId = window.requestAnimationFrame(tick);
      } else {
        setPhaseIndex(2);
        setTypedLength(BOOT_PHASES[2].text.length);
        setProgress(100);
      }
    };

    rafId = window.requestAnimationFrame(tick);

    const fadeTimer = window.setTimeout(() => {
      setIsFadingOut(true);
    }, TOTAL_BOOT_MS);

    const doneTimer = window.setTimeout(() => {
      onComplete();
    }, TOTAL_BOOT_MS + FADE_DURATION_MS);

    return () => {
      window.cancelAnimationFrame(rafId);
      window.clearTimeout(fadeTimer);
      window.clearTimeout(doneTimer);
    };
  }, [onComplete]);

  const currentMessage = BOOT_PHASES[phaseIndex].text.slice(0, typedLength);
  const isReady = phaseIndex === 2;

  return (
    <div
      role="status"
      aria-live="polite"
      aria-label="Initializing SafeLink AI"
      className={`fixed inset-0 z-50 flex flex-col items-center justify-center bg-[#050505] px-6 transition-opacity duration-300 ease-out ${
        isFadingOut ? 'pointer-events-none opacity-0' : 'opacity-100'
      }`}
    >
      <div className="relative flex w-full max-w-sm flex-col items-center text-center">
        {/* Subtle neon emerald ambient glow */}
        <div
          aria-hidden="true"
          className="pointer-events-none absolute -top-8 h-36 w-36 rounded-full bg-emerald-500/20 blur-3xl"
        />

        {/* Glowing Shield + Hacker Terminal Icon */}
        <div className="relative flex h-20 w-20 items-center justify-center rounded-2xl border border-emerald-400/45 bg-[#0d0d0d] shadow-[0_0_32px_rgba(16,185,129,0.28)]">
          <ShieldCheck
            className="h-10 w-10 text-emerald-400 drop-shadow-[0_0_10px_rgba(52,211,153,0.7)]"
            aria-hidden="true"
          />
          <div className="absolute -right-2 -bottom-2 flex h-8 w-8 items-center justify-center rounded-lg border border-emerald-400/50 bg-[#050505] shadow-[0_0_14px_rgba(16,185,129,0.35)]">
            <Terminal className="h-4 w-4 text-cyan-300" aria-hidden="true" />
          </div>
        </div>

        {/* Title */}
        <h2 className="mt-6 font-display text-2xl font-bold tracking-tight text-white">
          SafeLink <span className="text-emerald-400">AI</span>
        </h2>

        {/* Fast-Typing Terminal Status Line */}
        <div className="mt-4 flex min-h-[24px] w-full items-center justify-center gap-2 font-mono text-xs tracking-wider">
          <span className="text-emerald-500" aria-hidden="true">
            &gt;
          </span>
          <span className={isReady ? 'font-semibold text-emerald-400' : 'text-neutral-200'}>
            {currentMessage}
          </span>
          <span
            aria-hidden="true"
            className="inline-block h-3.5 w-1.5 animate-pulse bg-emerald-400"
          />
        </div>

        {/* Progress Bar */}
        <div className="mt-4 w-full space-y-2">
          <div className="h-1.5 w-full overflow-hidden rounded-full border border-emerald-500/25 bg-[#0d0d0d]">
            <div
              className="h-full w-full origin-left bg-gradient-to-r from-emerald-500 via-emerald-400 to-cyan-400 shadow-[0_0_12px_rgba(16,185,129,0.7)] transition-transform duration-75 ease-linear"
              style={{ transform: `scaleX(${progress / 100})` }}
            />
          </div>
          <div className="flex items-center justify-between font-mono text-[11px] text-neutral-500 tabular-nums">
            <span>BOOT SEQUENCE</span>
            <span className="text-emerald-400">{progress}%</span>
          </div>
        </div>
      </div>
    </div>
  );
}
