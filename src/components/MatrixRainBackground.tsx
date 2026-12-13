import React, { useEffect, useRef } from 'react';

const CHARS = '010101010123456789ABCDEF';
const FONT_SIZE = 15;
const COLUMN_WIDTH = 18;
const FRAME_INTERVAL_MS = 45;

export function MatrixRainBackground() {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;

    const ctx = canvas.getContext('2d', { alpha: true });
    if (!ctx) return;

    let animationId: number | null = null;
    let width = 0;
    let height = 0;
    let drops: number[] = [];
    let speeds: number[] = [];
    let isCyanColumn: boolean[] = [];
    let lastTick = 0;

    const setupCanvas = () => {
      const dpr = Math.min(window.devicePixelRatio || 1, 1.5);
      width = window.innerWidth;
      height = window.innerHeight;

      canvas.width = Math.floor(width * dpr);
      canvas.height = Math.floor(height * dpr);
      canvas.style.width = `${width}px`;
      canvas.style.height = `${height}px`;

      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.fillStyle = '#050505';
      ctx.fillRect(0, 0, width, height);

      const columns = Math.max(1, Math.ceil(width / COLUMN_WIDTH));
      const rows = Math.ceil(height / FONT_SIZE);

      drops = Array.from({ length: columns }, () => Math.floor(Math.random() * rows));
      speeds = Array.from({ length: columns }, () => 0.7 + Math.random() * 0.75);
      isCyanColumn = Array.from({ length: columns }, () => Math.random() > 0.78);
    };

    setupCanvas();

    const draw = (timestamp: number) => {
      if (document.hidden) {
        animationId = requestAnimationFrame(draw);
        return;
      }

      if (timestamp - lastTick < FRAME_INTERVAL_MS) {
        animationId = requestAnimationFrame(draw);
        return;
      }
      lastTick = timestamp;

      // Pure black #050505 trail fade for crisp vibrant green code
      ctx.fillStyle = 'rgba(5, 5, 5, 0.09)';
      ctx.fillRect(0, 0, width, height);

      ctx.font = `600 ${FONT_SIZE}px "JetBrains Mono", ui-monospace, monospace`;
      ctx.textBaseline = 'top';

      for (let i = 0; i < drops.length; i++) {
        const char = CHARS[Math.floor(Math.random() * CHARS.length)];
        const x = i * COLUMN_WIDTH;
        const y = Math.floor(drops[i]) * FONT_SIZE;

        const useCyan = isCyanColumn[i];
        const isBrightHead = Math.random() > 0.85;
        if (isBrightHead) {
          ctx.fillStyle = useCyan ? '#67e8f9' : '#6ee7b7';
        } else {
          ctx.fillStyle = useCyan ? '#06b6d4' : '#10b981';
        }

        ctx.fillText(char, x, y);

        if (y > height && Math.random() > 0.965) {
          drops[i] = 0;
          isCyanColumn[i] = Math.random() > 0.78;
        } else {
          drops[i] += speeds[i];
        }
      }

      animationId = requestAnimationFrame(draw);
    };

    animationId = requestAnimationFrame(draw);

    const handleResize = () => {
      setupCanvas();
    };

    window.addEventListener('resize', handleResize);

    return () => {
      if (animationId !== null) {
        cancelAnimationFrame(animationId);
      }
      window.removeEventListener('resize', handleResize);
    };
  }, []);

  return (
    <canvas
      ref={canvasRef}
      aria-hidden="true"
      className="pointer-events-none fixed inset-0 z-0 opacity-[0.22]"
    />
  );
}
