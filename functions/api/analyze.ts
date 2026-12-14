interface PagesEnv {
  GEMINI_API_KEY?: string;
}

interface PagesContext {
  request: Request;
  env: PagesEnv;
}

interface DomainAgeInput {
  domain?: string;
  status?: string;
  badgeLabel?: string;
  ageDays?: number | null;
  formattedAge?: string;
  registeredDate?: string | null;
  summaryForAi?: string;
}

interface HeuristicSummaryInput {
  protocol?: string;
  hostname?: string;
  tld?: string;
  subdomainCount?: number;
  hasRawIp?: boolean;
  hasAtSymbol?: boolean;
  isSuspiciousTld?: boolean;
  isUrlShortener?: boolean;
  isHttpOnly?: boolean;
  hasExcessiveSubdomains?: boolean;
  flagsTriggered?: string[];
  defangedUrl?: string;
  domainAge?: DomainAgeInput;
}

interface ScanRequestBody {
  url?: string;
  message?: string;
  imageBase64?: string;
  imageMimeType?: string;
  layer1?: HeuristicSummaryInput;
}

interface RedirectHop {
  url: string;
  defangedUrl: string;
  statusCode: number;
}

interface RedirectTraceResult {
  initialUrl: string;
  finalUrl: string;
  defangedFinalUrl: string;
  redirected: boolean;
  hops: RedirectHop[];
  note?: string;
  blockedReason?: string;
}

const ALLOWED_IMAGE_MIME_TYPES = new Set([
  'image/png',
  'image/jpeg',
  'image/webp',
  'image/gif',
]);
const MAX_IMAGE_BYTES = 6 * 1024 * 1024;
const MAX_REDIRECT_HOPS = 5;
const REDIRECT_TIMEOUT_MS = 5000;

function jsonResponse(payload: unknown, status = 200): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
    },
  });
}

function defangUrlServer(rawUrl: string): string {
  const trimmed = rawUrl.trim();
  try {
    const parsed = new URL(trimmed);
    const safeProto =
      parsed.protocol === 'https:'
        ? 'hxxps://'
        : parsed.protocol === 'http:'
          ? 'hxxp://'
          : `${parsed.protocol.replace(':', '')}://`;
    const defangedHost = parsed.hostname.replace(/\./g, '[.]');
    const portPart = parsed.port ? `:${parsed.port}` : '';
    const authPart = parsed.username
      ? `${parsed.username}${parsed.password ? `:${parsed.password}` : ''}@`
      : '';
    return `${safeProto}${authPart}${defangedHost}${portPart}${parsed.pathname}${parsed.search}${parsed.hash}`;
  } catch {
    return trimmed
      .replace(/^https:\/\//i, 'hxxps://')
      .replace(/^http:\/\//i, 'hxxp://')
      .replace(/\./g, '[.]');
  }
}

function isIpv4Literal(host: string): boolean {
  const parts = host.split('.');
  if (parts.length !== 4) return false;
  return parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) >= 0 && Number(p) <= 255);
}

function isPrivateOrReservedIpv4(ip: string): boolean {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((p) => Number.isNaN(p) || p < 0 || p > 255)) {
    return true;
  }
  const [a, b] = parts;
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local & cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 0 && parts[2] === 0) return true; // 192.0.0.0/24
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15
  if (a >= 224) return true; // multicast & reserved
  return false;
}

function isPrivateOrReservedHost(hostname: string): boolean {
  const clean = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (
    !clean ||
    clean === 'localhost' ||
    clean.endsWith('.localhost') ||
    clean.endsWith('.local') ||
    clean.endsWith('.internal') ||
    clean.endsWith('.arpa') ||
    clean === 'metadata.google.internal'
  ) {
    return true;
  }

  if (isIpv4Literal(clean)) {
    return isPrivateOrReservedIpv4(clean);
  }

  // IPv6 literal checks
  if (clean.includes(':')) {
    if (clean === '::' || clean === '::1') return true;
    if (clean.startsWith('fc') || clean.startsWith('fd')) return true;
    if (
      clean.startsWith('fe8') ||
      clean.startsWith('fe9') ||
      clean.startsWith('fea') ||
      clean.startsWith('feb')
    ) {
      return true;
    }
    if (clean.startsWith('::ffff:')) {
      const mapped = clean.slice(7);
      if (isIpv4Literal(mapped)) {
        return isPrivateOrReservedIpv4(mapped);
      }
      // Hex IPv4-mapped form e.g. ::ffff:7f00:1
      const hexParts = mapped.split(':');
      if (hexParts.length === 2) {
        const hi = parseInt(hexParts[0], 16);
        const lo = parseInt(hexParts[1], 16);
        if (!Number.isNaN(hi) && !Number.isNaN(lo)) {
          const ipv4 = `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
          return isPrivateOrReservedIpv4(ipv4);
        }
      }
      return true;
    }
  }

  return false;
}

function assertSafeExternalUrl(rawUrl: string): { ok: true; parsed: URL } | { ok: false; reason: string } {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { ok: false, reason: 'Malformed URL encountered during redirect check.' };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return {
      ok: false,
      reason: `Blocked non-HTTP protocol (${parsed.protocol}) during redirect trace.`,
    };
  }

  if (isPrivateOrReservedHost(parsed.hostname)) {
    return {
      ok: false,
      reason: 'Blocked local, private, or internal network address during redirect trace.',
    };
  }

  return { ok: true, parsed };
}

async function traceUrlRedirects(startUrl: string): Promise<RedirectTraceResult> {
  const hops: RedirectHop[] = [];
  let currentUrl = startUrl;
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), REDIRECT_TIMEOUT_MS);

  try {
    for (let step = 0; step < MAX_REDIRECT_HOPS; step++) {
      const safety = assertSafeExternalUrl(currentUrl);
      if (!safety.ok) {
        return {
          initialUrl: startUrl,
          finalUrl: currentUrl,
          defangedFinalUrl: defangUrlServer(currentUrl),
          redirected: hops.length > 0 && currentUrl !== startUrl,
          hops,
          blockedReason: safety.reason,
          note: safety.reason,
        };
      }

      let res: Response;
      try {
        res = await fetch(currentUrl, {
          method: 'HEAD',
          redirect: 'manual',
          signal: controller.signal,
          headers: {
            'User-Agent': 'SafeLinkAI-RedirectTracer/1.0',
            Accept: '*/*',
          },
        });

        if (res.status === 405 || res.status === 501 || res.status === 403) {
          await res.body?.cancel();
          res = await fetch(currentUrl, {
            method: 'GET',
            redirect: 'manual',
            signal: controller.signal,
            headers: {
              'User-Agent': 'SafeLinkAI-RedirectTracer/1.0',
              Accept: 'text/html,application/xhtml+xml;q=0.9,*/*;q=0.8',
            },
          });
        }
      } catch (err) {
        const isTimeout = err instanceof Error && err.name === 'AbortError';
        return {
          initialUrl: startUrl,
          finalUrl: currentUrl,
          defangedFinalUrl: defangUrlServer(currentUrl),
          redirected: currentUrl !== startUrl,
          hops,
          note: isTimeout
            ? 'Redirect trace timed out after 5 seconds.'
            : 'Target server did not respond to safe redirect probe.',
        };
      }

      const status = res.status;
      const locationHeader = res.headers.get('location');
      await res.body?.cancel();

      hops.push({
        url: currentUrl,
        defangedUrl: defangUrlServer(currentUrl),
        statusCode: status,
      });

      const isRedirect = status >= 300 && status < 400 && Boolean(locationHeader);
      if (!isRedirect || !locationHeader) {
        return {
          initialUrl: startUrl,
          finalUrl: currentUrl,
          defangedFinalUrl: defangUrlServer(currentUrl),
          redirected: hops.length > 1 || currentUrl !== startUrl,
          hops,
          note:
            hops.length > 1
              ? `Unmasked ${hops.length - 1} redirect hop${hops.length - 1 === 1 ? '' : 's'} cleanly.`
              : 'Direct destination (no HTTP redirect detected).',
        };
      }

      try {
        currentUrl = new URL(locationHeader, currentUrl).toString();
      } catch {
        return {
          initialUrl: startUrl,
          finalUrl: currentUrl,
          defangedFinalUrl: defangUrlServer(currentUrl),
          redirected: hops.length > 1,
          hops,
          note: 'Redirect header contained an invalid target URL.',
        };
      }
    }

    return {
      initialUrl: startUrl,
      finalUrl: currentUrl,
      defangedFinalUrl: defangUrlServer(currentUrl),
      redirected: currentUrl !== startUrl,
      hops,
      note: `Stopped after maximum ${MAX_REDIRECT_HOPS} redirect hops.`,
    };
  } finally {
    clearTimeout(timeoutId);
  }
}

const SYSTEM_INSTRUCTION = `You are a senior cybersecurity threat analyst specializing in phishing detection, multimodal scam screenshot forensics, social engineering, and consumer scam prevention—with deep expertise in both Sri Lankan scams and global phishing campaigns.

Regional & Global Threat Knowledge:
- Sri Lankan phishing & scam patterns: fake alerts impersonating Sampath Bank (Vishwa), Bank of Ceylon (BOC), Commercial Bank (ComBank), Hatton National Bank (HNB), Seylan Bank, NSB, Nations Trust Bank, Dialog, Mobitel, Sri Lanka Post (SL Post), Daraz, or local couriers demanding small customs/redelivery fees; fake overseas job/visa offers, fake lottery/prize links, instant loan apps, and WhatsApp OTP hijacking.
- Global phishing patterns: lookalike/typosquatted domains, brand keywords stuffed into subdomains or hyphens, high-abuse TLDs (.xyz, .top, .club, .vip, .tk, .ml), URL shorteners hiding final destinations, raw IP hosts, unsecured http:// credential pages, and psychological urgency/fear tactics ("account suspended", "verify within 2 hours", "parcel held").

Multimodal Screenshot, Redirect & Domain Age Rules:
1. If a screenshot image is attached, inspect ALL visible text, sender names/numbers, logos, QR codes, and clickable links in the image. Populate "extractedText" with a concise transcription of the suspicious message text visible in the image, and populate "extractedUrl" with the primary suspicious URL found in the image (if any).
2. Evaluate the target URL, any unmasked redirect final destination URL, Live RDAP Domain Age & Registration evidence, the accompanying text or screenshot content, and the Layer 1 heuristic signals provided.
3. If Live RDAP Domain Age shows < 30 days (CRITICAL), explicitly add "Newly Registered Domain (Only X days old)" to "redFlags", treat it as a major phishing indicator in your riskScore, and explain this brand-new registration risk clearly in both English and Sinhala. If RDAP status is UNAVAILABLE (e.g., ccTLDs like .lk), do not penalize the domain solely for lacking public RDAP data.
4. Assign an objective riskScore from 0 to 100:
   - 0 to 30: "SAFE" (legitimate official domain, clean context, no impersonation or social engineering)
   - 31 to 70: "SUSPICIOUS" (ambiguous shorteners, unverified domains, mild red flags, or missing context)
   - 71 to 100: "HIGH RISK / PHISHING" (clear brand impersonation, fraudulent urgency, suspicious TLD + credential request, newly registered <30d domain, or known scam pattern)
5. Populate "redFlags" with 2 to 6 concrete, specific technical and psychological warning signs found (or positive verification notes if SAFE).
6. Provide clear, plain-language explanations and practical safety advice for non-technical everyday users in BOTH:
   - English ("explanationEn", "adviceEn")
   - Natural, clear, accurate Sinhala Unicode ("explanationSi", "adviceSi") so Sri Lankan users and elderly family members can immediately understand why a link or screenshot message is dangerous or safe and what to do next (e.g., never share OTPs/PINs, call the bank's official hotline directly).
7. Provide "whatsappWarning": a concise, ready-to-forward plain-text alert message (combining a brief English + Sinhala caution) referencing ONLY the defanged URL (never a clickable link) so users can safely warn family members in WhatsApp groups.`;

const RESPONSE_SCHEMA = {
  type: 'OBJECT',
  properties: {
    riskScore: {
      type: 'INTEGER',
      description: 'Risk score from 0 (completely safe) to 100 (confirmed phishing/scam).',
    },
    verdict: {
      type: 'STRING',
      description: 'Must be exactly one of: "SAFE", "SUSPICIOUS", or "HIGH RISK / PHISHING".',
    },
    scamCategory: {
      type: 'STRING',
      description:
        'Short category label such as "Fake Bank Alert", "Courier / Customs Scam", "URL Shortener / Unverified", or "Legitimate Official Portal".',
    },
    extractedText: {
      type: 'STRING',
      description:
        'Text extracted from the uploaded scam screenshot, if an image was provided; otherwise empty string.',
    },
    extractedUrl: {
      type: 'STRING',
      description:
        'Primary URL visible inside the uploaded scam screenshot, if any; otherwise empty string.',
    },
    redFlags: {
      type: 'ARRAY',
      items: { type: 'STRING' },
      description:
        'List of exact technical and psychological red flags observed (or positive trust signals if safe).',
    },
    explanationEn: {
      type: 'STRING',
      description: 'Clear, plain-English explanation of why this link/message/screenshot is risky or safe.',
    },
    adviceEn: {
      type: 'STRING',
      description: 'Actionable safety advice in English telling the user what to do or avoid.',
    },
    explanationSi: {
      type: 'STRING',
      description:
        'Clear, natural Sinhala (සිංහල) explanation for non-technical users explaining why the link/message/screenshot is dangerous or safe.',
    },
    adviceSi: {
      type: 'STRING',
      description: 'Actionable safety advice in Sinhala (සිංහල) telling the user how to stay safe.',
    },
    whatsappWarning: {
      type: 'STRING',
      description:
        'A ready-to-copy WhatsApp warning message in English and Sinhala using only defanged URLs (never clickable URLs).',
    },
  },
  required: [
    'riskScore',
    'verdict',
    'scamCategory',
    'extractedText',
    'extractedUrl',
    'redFlags',
    'explanationEn',
    'adviceEn',
    'explanationSi',
    'adviceSi',
    'whatsappWarning',
  ],
};

function normalizeVerdict(score: number): 'SAFE' | 'SUSPICIOUS' | 'HIGH RISK / PHISHING' {
  if (score <= 30) return 'SAFE';
  if (score <= 70) return 'SUSPICIOUS';
  return 'HIGH RISK / PHISHING';
}

function parseBase64Image(
  rawBase64?: string,
  declaredMime?: string
): { valid: true; data: string; mimeType: string } | { valid: false; error: string } {
  if (!rawBase64 || typeof rawBase64 !== 'string') {
    return { valid: false, error: 'Invalid screenshot image payload.' };
  }

  let mimeType = typeof declaredMime === 'string' ? declaredMime.trim().toLowerCase() : '';
  let base64Data = rawBase64.trim();

  const dataUrlMatch = base64Data.match(/^data:([a-zA-Z0-9/+.-]+);base64,(.+)$/);
  if (dataUrlMatch) {
    mimeType = dataUrlMatch[1].toLowerCase();
    base64Data = dataUrlMatch[2];
  }

  if (!ALLOWED_IMAGE_MIME_TYPES.has(mimeType)) {
    return {
      valid: false,
      error: 'Unsupported image format. Upload a PNG, JPG, WebP, or GIF screenshot.',
    };
  }

  const cleanBase64 = base64Data.replace(/\s+/g, '');
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(cleanBase64)) {
    return { valid: false, error: 'Corrupted base64 image data.' };
  }

  const estimatedBytes = Math.floor((cleanBase64.length * 3) / 4);
  if (estimatedBytes > MAX_IMAGE_BYTES) {
    return {
      valid: false,
      error: 'Screenshot image is too large. Please upload an image smaller than 6 MB.',
    };
  }

  return { valid: true, data: cleanBase64, mimeType };
}

function mapGeminiRestError(status: number, rawMessage: string): { status: number; message: string } {
  if (
    status === 401 ||
    status === 403 ||
    /API_KEY_INVALID|PERMISSION_DENIED|UNAUTHENTICATED/i.test(rawMessage)
  ) {
    return {
      status: 400,
      message:
        'Gemini API authentication failed. Verify GEMINI_API_KEY in Cloudflare Pages environment variables.',
    };
  }
  if (status === 429 || /RESOURCE_EXHAUSTED|quota/i.test(rawMessage)) {
    return {
      status: 429,
      message: 'Rate limit reached on the Gemini API. Please wait a moment and try scanning again.',
    };
  }
  if (status === 404 || /NOT_FOUND/i.test(rawMessage)) {
    return {
      status: 500,
      message: `AI model error: ${rawMessage}`,
    };
  }
  const safeStatus =
    status >= 400 && status < 600 && status !== 403 && status !== 502 && status !== 503 && status !== 504
      ? status
      : 500;
  return {
    status: safeStatus,
    message: rawMessage || 'Unexpected error during AI threat analysis.',
  };
}

export async function onRequestOptions(): Promise<Response> {
  return new Response(null, { status: 204 });
}

export async function onRequestPost(context: PagesContext): Promise<Response> {
  let body: ScanRequestBody;
  try {
    body = (await context.request.json()) as ScanRequestBody;
  } catch {
    return jsonResponse({ error: 'Invalid JSON request body.' }, 400);
  }

  const rawUrl = typeof body?.url === 'string' ? body.url.trim() : '';
  const messageText = typeof body?.message === 'string' ? body.message.trim() : '';
  const hasImage = typeof body?.imageBase64 === 'string' && body.imageBase64.trim().length > 0;
  const layer1 = body?.layer1 || {};

  if (!rawUrl && !hasImage) {
    return jsonResponse(
      { error: 'Provide either a URL or a scam screenshot image to analyze.' },
      400
    );
  }

  if (rawUrl) {
    try {
      const parsed = new URL(rawUrl);
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        return jsonResponse({ error: 'Only http:// and https:// URLs are supported.' }, 400);
      }
    } catch {
      return jsonResponse({ error: 'Invalid URL format provided.' }, 400);
    }
  }

  let imagePart: { inlineData: { mimeType: string; data: string } } | null = null;
  if (hasImage) {
    const parsedImage = parseBase64Image(body.imageBase64, body.imageMimeType);
    if (!parsedImage.valid) {
      return jsonResponse({ error: parsedImage.error }, 400);
    }
    imagePart = {
      inlineData: {
        mimeType: parsedImage.mimeType,
        data: parsedImage.data,
      },
    };
  }

  const apiKey = context.env?.GEMINI_API_KEY?.trim();
  if (!apiKey) {
    return jsonResponse(
      {
        error:
          'GEMINI_API_KEY is not configured in Cloudflare Pages environment variables.',
      },
      500
    );
  }

  let redirectTrace: RedirectTraceResult | undefined;
  if (rawUrl) {
    redirectTrace = await traceUrlRedirects(rawUrl);
  }

  const defanged = rawUrl
    ? layer1.defangedUrl || defangUrlServer(rawUrl)
    : 'Screenshot image uploaded (no manual URL typed)';

  const redirectSection = redirectTrace
    ? `
Redirect Tracer Findings:
- Redirected: ${redirectTrace.redirected}
- Hop Count: ${redirectTrace.hops.length}
- Final Destination URL: ${redirectTrace.finalUrl}
- Final Destination Defanged: ${redirectTrace.defangedFinalUrl}
- Redirect Chain: ${redirectTrace.hops.map((h) => `${h.statusCode} -> ${h.defangedUrl}`).join(' | ') || 'None'}
- Tracer Note: ${redirectTrace.note || 'None'}`
    : '';

  const domainAge = layer1.domainAge;
  const domainAgeSection = domainAge
    ? `
Live RDAP Domain Age & Registration Evidence:
- Queried Root Domain: ${domainAge.domain || 'Unknown'}
- Registration Date: ${domainAge.registeredDate || 'Unavailable'}
- Domain Age: ${domainAge.formattedAge || 'Unavailable'}${typeof domainAge.ageDays === 'number' ? ` (${domainAge.ageDays} days old)` : ''}
- RDAP Risk Level: ${domainAge.status || 'UNAVAILABLE'}
- RDAP Summary: ${domainAge.summaryForAi || 'N/A'}`
    : '';

  const analysisPrompt = `Analyze the following suspicious ${hasImage ? 'screenshot image and ' : ''}link/message context.

Target URL: ${rawUrl || '(No URL manually typed — inspect the uploaded screenshot image for links and sender details)'}
Defanged URL (use defanged URLs only in whatsappWarning): ${defanged}
Accompanying Message Text: ${messageText || '(No accompanying text pasted)'}

Layer 1 Client-Side Heuristic Findings:
- Protocol: ${layer1.protocol || 'unknown'} (Unsecured HTTP: ${Boolean(layer1.isHttpOnly)})
- Hostname: ${layer1.hostname || 'unknown'}
- Top-Level Domain (TLD): ${layer1.tld || 'unknown'} (Suspicious TLD: ${Boolean(layer1.isSuspiciousTld)})
- Raw IP Host: ${Boolean(layer1.hasRawIp)}
- "@" Symbol Trick: ${Boolean(layer1.hasAtSymbol)}
- Extra Subdomains Count: ${typeof layer1.subdomainCount === 'number' ? layer1.subdomainCount : 0} (Excessive: ${Boolean(layer1.hasExcessiveSubdomains)})
- URL Shortener: ${Boolean(layer1.isUrlShortener)}
- Heuristic Flags Triggered: ${Array.isArray(layer1.flagsTriggered) && layer1.flagsTriggered.length > 0 ? layer1.flagsTriggered.join('; ') : 'None'}
${domainAgeSection}
${redirectSection}

Return a structured JSON threat analysis strictly matching the schema.`;

  const parts: Array<
    { text: string } | { inlineData: { mimeType: string; data: string } }
  > = imagePart ? [imagePart, { text: analysisPrompt }] : [{ text: analysisPrompt }];

  const modelCandidates = ['gemini-3.5-flash-lite', 'gemini-4-hydrogen'] as const;
  let lastStatus = 500;
  let lastErrorMessage = 'No response received from Gemini AI.';
  let rawModelText = '';

  for (let i = 0; i < modelCandidates.length; i++) {
    const modelName = modelCandidates[i];
    try {
      const geminiRes = await fetch(
        `https://generativelanguage.googleapis.com/v1beta/models/${modelName}:generateContent`,
        {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'x-goog-api-key': apiKey,
            'User-Agent': 'aistudio-build',
          },
          body: JSON.stringify({
            systemInstruction: {
              parts: [{ text: SYSTEM_INSTRUCTION }],
            },
            contents: [
              {
                role: 'user',
                parts,
              },
            ],
            generationConfig: {
              responseMimeType: 'application/json',
              responseSchema: RESPONSE_SCHEMA,
            },
          }),
        }
      );

      if (!geminiRes.ok) {
        const errText = await geminiRes.text();
        let parsedMessage = errText;
        try {
          const errJson = JSON.parse(errText) as { error?: { message?: string } };
          parsedMessage = errJson?.error?.message || errText;
        } catch {
          // keep raw error text
        }

        lastStatus = geminiRes.status;
        lastErrorMessage = parsedMessage;

        const isTransient =
          geminiRes.status === 503 ||
          geminiRes.status === 429 ||
          geminiRes.status === 500 ||
          /UNAVAILABLE|RESOURCE_EXHAUSTED|high demand|overloaded/i.test(parsedMessage);

        if (!isTransient || i === modelCandidates.length - 1) {
          const mapped = mapGeminiRestError(lastStatus, lastErrorMessage);
          return jsonResponse({ error: mapped.message }, mapped.status);
        }

        await new Promise((resolve) => setTimeout(resolve, 400));
        continue;
      }

      const geminiData = (await geminiRes.json()) as {
        candidates?: Array<{
          content?: {
            parts?: Array<{ text?: string }>;
          };
        }>;
      };

      rawModelText = (
        geminiData?.candidates?.[0]?.content?.parts
          ?.map((p) => p.text || '')
          .join('') || ''
      ).trim();

      if (!rawModelText) {
        return jsonResponse({ error: 'Empty response received from Gemini AI.' }, 500);
      }

      break;
    } catch (err) {
      lastStatus = 500;
      lastErrorMessage =
        err instanceof Error ? err.message : 'Failed to reach Gemini API upstream.';
      if (i === modelCandidates.length - 1) {
        return jsonResponse({ error: lastErrorMessage }, 500);
      }
      await new Promise((resolve) => setTimeout(resolve, 400));
    }
  }

  if (!rawModelText) {
    const mapped = mapGeminiRestError(lastStatus, lastErrorMessage);
    return jsonResponse({ error: mapped.message }, mapped.status);
  }

  let parsedJson: {
    riskScore?: number;
    verdict?: string;
    scamCategory?: string;
    extractedText?: string;
    extractedUrl?: string;
    redFlags?: string[];
    explanationEn?: string;
    adviceEn?: string;
    explanationSi?: string;
    adviceSi?: string;
    whatsappWarning?: string;
  };

  try {
    parsedJson = JSON.parse(rawModelText);
  } catch {
    return jsonResponse({ error: 'AI returned malformed JSON response.' }, 500);
  }

  const clampedScore = Math.max(0, Math.min(100, Math.round(Number(parsedJson.riskScore ?? 50))));
  const normalizedVerdict = normalizeVerdict(clampedScore);

  const extractedUrl =
    typeof parsedJson.extractedUrl === 'string' ? parsedJson.extractedUrl.trim() : '';
  if (!redirectTrace && extractedUrl) {
    try {
      const parsedExtracted = new URL(extractedUrl);
      if (parsedExtracted.protocol === 'http:' || parsedExtracted.protocol === 'https:') {
        redirectTrace = await traceUrlRedirects(parsedExtracted.toString());
      }
    } catch {
      // Ignore non-URL extracted values
    }
  }

  return jsonResponse({
    riskScore: clampedScore,
    verdict: normalizedVerdict,
    scamCategory: parsedJson.scamCategory || 'Link Threat Assessment',
    extractedText:
      typeof parsedJson.extractedText === 'string' ? parsedJson.extractedText.trim() : '',
    extractedUrl,
    redirectTrace,
    redFlags: Array.isArray(parsedJson.redFlags) ? parsedJson.redFlags : [],
    explanationEn: parsedJson.explanationEn || '',
    adviceEn: parsedJson.adviceEn || '',
    explanationSi: parsedJson.explanationSi || '',
    adviceSi: parsedJson.adviceSi || '',
    whatsappWarning: parsedJson.whatsappWarning || '',
  });
}
