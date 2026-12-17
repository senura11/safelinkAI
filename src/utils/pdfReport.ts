import { jsPDF } from 'jspdf';
import type { Layer1Result, Layer2Result } from '../types/scanner';
import { defangUrl } from './heuristics';

export interface PdfReportInput {
  layer1: Layer1Result;
  layer2: Layer2Result;
  scannedAt?: string;
  screenshotName?: string;
}

const PAGE_W = 1240;
const PAGE_H = 1754;
const MARGIN_X = 72;
const CONTENT_W = PAGE_W - MARGIN_X * 2;
const FOOTER_Y = PAGE_H - 56;
const MAX_CONTENT_Y = PAGE_H - 96;

function wrapTextLines(
  ctx: CanvasRenderingContext2D,
  text: string,
  maxWidth: number
): string[] {
  const clean = (text || '').replace(/\r/g, '').trim();
  if (!clean) return [];

  const paragraphs = clean.split('\n');
  const lines: string[] = [];

  for (const para of paragraphs) {
    const words = para.split(/\s+/).filter(Boolean);
    if (words.length === 0) {
      lines.push('');
      continue;
    }

    let currentLine = '';
    for (const word of words) {
      const candidate = currentLine ? `${currentLine} ${word}` : word;
      if (ctx.measureText(candidate).width <= maxWidth) {
        currentLine = candidate;
      } else {
        if (currentLine) {
          lines.push(currentLine);
        }
        // Handle extra-long unbroken tokens (like URLs)
        if (ctx.measureText(word).width > maxWidth) {
          let chunk = '';
          for (const ch of word) {
            if (ctx.measureText(chunk + ch).width > maxWidth) {
              lines.push(chunk);
              chunk = ch;
            } else {
              chunk += ch;
            }
          }
          currentLine = chunk;
        } else {
          currentLine = word;
        }
      }
    }
    if (currentLine) {
      lines.push(currentLine);
    }
  }

  return lines;
}

function getVerdictPalette(verdict: Layer2Result['verdict']) {
  if (verdict === 'SAFE') {
    return { fg: '#047857', bg: '#ecfdf5', border: '#a7f3d0', badge: 'SAFE' };
  }
  if (verdict === 'SUSPICIOUS') {
    return { fg: '#b45309', bg: '#fffbeb', border: '#fde68a', badge: 'SUSPICIOUS' };
  }
  return { fg: '#b91c1c', bg: '#fef2f2', border: '#fecaca', badge: 'HIGH RISK / PHISHING' };
}

export async function downloadSecurityReportPdf({
  layer1,
  layer2,
  scannedAt,
  screenshotName,
}: PdfReportInput): Promise<void> {
  if (document.fonts && document.fonts.ready) {
    await document.fonts.ready;
  }

  const timestamp = scannedAt ? new Date(scannedAt) : new Date();
  const reportId = `SL-${timestamp.getTime().toString(36).toUpperCase()}`;
  const formattedDate = timestamp.toLocaleString();

  const pages: string[] = [];
  const canvas = document.createElement('canvas');
  canvas.width = PAGE_W;
  canvas.height = PAGE_H;
  const ctx = canvas.getContext('2d');
  if (!ctx) {
    throw new Error('Unable to initialize PDF canvas renderer.');
  }

  let y = 0;

  const initPage = (isFirstPage: boolean) => {
    ctx.fillStyle = '#ffffff';
    ctx.fillRect(0, 0, PAGE_W, PAGE_H);

    if (isFirstPage) {
      // Top Official Dark Header Band
      ctx.fillStyle = '#050505';
      ctx.fillRect(0, 0, PAGE_W, 146);

      ctx.fillStyle = '#10b981';
      ctx.fillRect(0, 142, PAGE_W, 4);

      ctx.fillStyle = '#10b981';
      ctx.font = '700 18px "JetBrains Mono", monospace';
      ctx.fillText('SAFELINK AI  //  THREAT INTELLIGENCE', MARGIN_X, 50);

      ctx.fillStyle = '#ffffff';
      ctx.font = '700 32px "Plus Jakarta Sans", "DM Sans", sans-serif';
      ctx.fillText('Official Phishing & Scam Security Report', MARGIN_X, 94);

      ctx.fillStyle = '#a3a3a3';
      ctx.font = '500 16px "JetBrains Mono", monospace';
      ctx.fillText(`Report ID: ${reportId}   |   Scanned: ${formattedDate}`, MARGIN_X, 124);

      y = 184;
    } else {
      ctx.fillStyle = '#050505';
      ctx.fillRect(0, 0, PAGE_W, 72);
      ctx.fillStyle = '#10b981';
      ctx.fillRect(0, 70, PAGE_W, 2);

      ctx.fillStyle = '#ffffff';
      ctx.font = '700 18px "Plus Jakarta Sans", sans-serif';
      ctx.fillText('SafeLink AI — Security Report (Continued)', MARGIN_X, 44);

      ctx.fillStyle = '#a3a3a3';
      ctx.font = '500 14px "JetBrains Mono", monospace';
      ctx.fillText(reportId, PAGE_W - MARGIN_X - ctx.measureText(reportId).width, 44);

      y = 110;
    }
  };

  const commitPage = () => {
    pages.push(canvas.toDataURL('image/png'));
  };

  const ensureSpace = (neededHeight: number) => {
    if (y + neededHeight > MAX_CONTENT_Y) {
      commitPage();
      initPage(false);
    }
  };

  const drawSectionHeading = (title: string) => {
    ensureSpace(56);
    ctx.fillStyle = '#0f172a';
    ctx.font = '700 22px "Plus Jakarta Sans", "DM Sans", "Noto Sans Sinhala", sans-serif';
    ctx.fillText(title, MARGIN_X, y);
    y += 12;
    ctx.fillStyle = '#e2e8f0';
    ctx.fillRect(MARGIN_X, y, CONTENT_W, 2);
    y += 28;
  };

  const drawParagraph = (
    text: string,
    font = '400 18px "DM Sans", "Noto Sans Sinhala", sans-serif',
    color = '#1e293b',
    lineHeight = 29
  ) => {
    ctx.font = font;
    const lines = wrapTextLines(ctx, text, CONTENT_W);
    for (const line of lines) {
      ensureSpace(lineHeight + 6);
      ctx.font = font;
      ctx.fillStyle = color;
      ctx.fillText(line, MARGIN_X, y);
      y += lineHeight;
    }
    y += 8;
  };

  // Start Page 1
  initPage(true);

  // Verdict & Risk Score Box
  const palette = getVerdictPalette(layer2.verdict);
  const boxH = 132;
  ctx.fillStyle = palette.bg;
  ctx.fillRect(MARGIN_X, y, CONTENT_W, boxH);
  ctx.strokeStyle = palette.border;
  ctx.lineWidth = 2;
  ctx.strokeRect(MARGIN_X, y, CONTENT_W, boxH);

  ctx.fillStyle = palette.fg;
  ctx.font = '700 44px "JetBrains Mono", monospace';
  ctx.fillText(`${layer2.riskScore}`, MARGIN_X + 28, y + 66);

  ctx.fillStyle = '#64748b';
  ctx.font = '600 16px "DM Sans", sans-serif';
  ctx.fillText('RISK SCORE / 100', MARGIN_X + 28, y + 98);

  const dividerX = MARGIN_X + 220;
  ctx.fillStyle = palette.border;
  ctx.fillRect(dividerX, y + 20, 2, boxH - 40);

  ctx.fillStyle = palette.fg;
  ctx.font = '700 28px "Plus Jakarta Sans", sans-serif';
  ctx.fillText(palette.badge, dividerX + 28, y + 58);

  ctx.fillStyle = '#334155';
  ctx.font = '500 18px "DM Sans", sans-serif';
  ctx.fillText(`Classification: ${layer2.scamCategory}`, dividerX + 28, y + 94);

  y += boxH + 34;

  // Target & Unmasked Destination Details
  drawSectionHeading('Scanned Target & Redirect Trace');

  const targetLabel = layer1.isScreenshotOnly
    ? 'Scanned Screenshot'
    : layer1.isTextOnly
      ? layer1.inputMode === 'qr'
        ? 'Scanned QR Text (Defanged)'
        : 'Scanned Message Text (Defanged)'
      : layer1.inputMode === 'qr'
        ? 'Scanned QR Link (Defanged)'
        : 'Scanned Input (Defanged)';

  const targetDisplay = layer1.isScreenshotOnly
    ? screenshotName
      ? `Uploaded Scam Screenshot (${screenshotName})`
      : 'Uploaded Scam Screenshot'
    : layer1.defangedUrl;

  drawParagraph(
    `${targetLabel}: ${targetDisplay}`,
    '600 17px "JetBrains Mono", monospace',
    '#0f172a',
    26
  );

  if (layer2.extractedUrl) {
    drawParagraph(
      `URL Extracted from Screenshot (Defanged): ${defangUrl(layer2.extractedUrl)}`,
      '500 17px "JetBrains Mono", monospace',
      '#0f172a',
      26
    );
  }

  if (layer2.redirectTrace) {
    const trace = layer2.redirectTrace;
    const unmaskedLabel = trace.redirected
      ? `Unmasked Final Destination (${trace.hops.length - 1} redirect hop${trace.hops.length - 1 === 1 ? '' : 's'}): ${trace.defangedFinalUrl}`
      : `Final Destination (No Redirect): ${trace.defangedFinalUrl}`;
    drawParagraph(
      unmaskedLabel,
      '600 17px "JetBrains Mono", monospace',
      trace.redirected ? '#b45309' : '#047857',
      26
    );
    if (trace.note) {
      drawParagraph(`Tracer Note: ${trace.note}`, '400 16px "DM Sans", sans-serif', '#475569', 24);
    }
  }

  if (layer2.extractedText) {
    drawParagraph(
      `Extracted Message Text: "${layer2.extractedText}"`,
      '400 16px "DM Sans", "Noto Sans Sinhala", sans-serif',
      '#334155',
      25
    );
  }

  y += 10;

  // Red Flags Section
  drawSectionHeading(
    layer2.verdict === 'SAFE' ? 'Verification & Trust Signals' : 'Detected Red Flags'
  );
  for (const flag of layer2.redFlags) {
    ctx.font = '400 18px "DM Sans", "Noto Sans Sinhala", sans-serif';
    const lines = wrapTextLines(ctx, `• ${flag}`, CONTENT_W - 12);
    for (const line of lines) {
      ensureSpace(32);
      ctx.font = '400 18px "DM Sans", "Noto Sans Sinhala", sans-serif';
      ctx.fillStyle = '#1e293b';
      ctx.fillText(line, MARGIN_X + 8, y);
      y += 28;
    }
    y += 4;
  }

  y += 14;

  // English Analysis & Advice
  drawSectionHeading('English Threat Analysis & Safety Guidance');
  drawParagraph(layer2.explanationEn, '400 18px "DM Sans", sans-serif', '#1e293b', 28);
  drawParagraph(
    `Recommended Action: ${layer2.adviceEn}`,
    '600 18px "DM Sans", sans-serif',
    '#0f172a',
    28
  );

  y += 14;

  // Sinhala Analysis & Advice
  drawSectionHeading('සිංහල පැහැදිලි කිරීම සහ ආරක්ෂිත උපදෙස් (Sinhala Guidance)');
  drawParagraph(
    layer2.explanationSi,
    '400 18px "Noto Sans Sinhala", "DM Sans", sans-serif',
    '#1e293b',
    32
  );
  drawParagraph(
    `ආරක්ෂිතව කටයුතු කළ යුතු ආකාරය: ${layer2.adviceSi}`,
    '600 18px "Noto Sans Sinhala", "DM Sans", sans-serif',
    '#0f172a',
    32
  );

  y += 14;

  // Layer 1 Heuristics & Technical Forensics Summary
  drawSectionHeading('Technical Forensics & Domain Age (RDAP)');

  if (layer1.domainAge) {
    const rdap = layer1.domainAge;
    const rdapColor =
      rdap.status === 'CRITICAL'
        ? '#b91c1c'
        : rdap.status === 'WARNING'
          ? '#b45309'
          : rdap.status === 'TRUSTED'
            ? '#047857'
            : '#475569';

    drawParagraph(
      `Domain Age (Live RDAP): ${rdap.formattedAge}   |   Status: ${rdap.badgeLabel}`,
      '700 17px "JetBrains Mono", monospace',
      rdapColor,
      26
    );
    drawParagraph(
      `Root Domain: ${rdap.domain}   |   Registered: ${rdap.registeredDate ?? 'Unavailable'}`,
      '500 16px "JetBrains Mono", monospace',
      '#334155',
      25
    );
    if (rdap.sinhalaNote) {
      drawParagraph(
        rdap.sinhalaNote,
        '400 16px "Noto Sans Sinhala", "DM Sans", sans-serif',
        rdap.status === 'CRITICAL' ? '#b91c1c' : '#334155',
        26
      );
    }
  }

  for (const check of layer1.checks) {
    ensureSpace(58);
    const statusColor =
      check.status === 'pass' ? '#047857' : check.status === 'warn' ? '#b45309' : '#b91c1c';
    const statusLabel = check.status.toUpperCase();

    ctx.font = '700 15px "JetBrains Mono", monospace';
    ctx.fillStyle = statusColor;
    ctx.fillText(`[${statusLabel}]`, MARGIN_X, y);

    ctx.font = '600 17px "DM Sans", sans-serif';
    ctx.fillStyle = '#0f172a';
    ctx.fillText(`${check.label}: `, MARGIN_X + 82, y);

    const labelWidth = ctx.measureText(`${check.label}: `).width;
    ctx.font = '500 16px "JetBrains Mono", monospace';
    ctx.fillStyle = '#334155';
    const valLines = wrapTextLines(ctx, check.value, CONTENT_W - 88 - labelWidth);
    ctx.fillText(valLines[0] || check.value, MARGIN_X + 82 + labelWidth, y);
    y += 28;
  }

  commitPage();

  // Stamp footer onto each generated page image via temporary offscreen re-draw & write PDF
  const pdf = new jsPDF({
    orientation: 'portrait',
    unit: 'mm',
    format: 'a4',
  });

  for (let i = 0; i < pages.length; i++) {
    const img = new Image();
    await new Promise<void>((resolve, reject) => {
      img.onload = () => resolve();
      img.onerror = () => reject(new Error('Failed to render PDF page.'));
      img.src = pages[i];
    });

    ctx.clearRect(0, 0, PAGE_W, PAGE_H);
    ctx.drawImage(img, 0, 0);

    ctx.fillStyle = '#e2e8f0';
    ctx.fillRect(MARGIN_X, FOOTER_Y - 22, CONTENT_W, 1);

    ctx.fillStyle = '#64748b';
    ctx.font = '500 14px "DM Sans", sans-serif';
    ctx.fillText(
      'Engineered & Owned by Senupama | SafeLink AI Threat Intelligence © 2026',
      MARGIN_X,
      FOOTER_Y
    );

    const pageStr = `Page ${i + 1} of ${pages.length}`;
    ctx.font = '500 14px "JetBrains Mono", monospace';
    ctx.fillText(pageStr, PAGE_W - MARGIN_X - ctx.measureText(pageStr).width, FOOTER_Y);

    const finalDataUrl = canvas.toDataURL('image/png');
    if (i > 0) {
      pdf.addPage();
    }
    pdf.addImage(finalDataUrl, 'PNG', 0, 0, 210, 297, undefined, 'FAST');
  }

  const safeDateSlug = timestamp.toISOString().slice(0, 19).replace(/[:T]/g, '-');
  pdf.save(`SafeLink-AI-Security-Report-${safeDateSlug}.pdf`);
}
