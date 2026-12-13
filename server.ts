import 'dotenv/config';
import express from 'express';
import path from 'path';
import { fileURLToPath } from 'url';
import { GoogleGenAI, Type } from '@google/genai';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT) || 3000;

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
}

interface ScanRequestBody {
  url?: string;
  message?: string;
  layer1?: HeuristicSummaryInput;
}

const SYSTEM_INSTRUCTION = `You are a senior cybersecurity threat analyst specializing in phishing detection, social engineering, and consumer scam prevention—with deep expertise in both Sri Lankan scams and global phishing campaigns.

Regional & Global Threat Knowledge:
- Sri Lankan phishing & scam patterns: fake alerts impersonating Sampath Bank (Vishwa), Bank of Ceylon (BOC), Commercial Bank (ComBank), Hatton National Bank (HNB), Seylan Bank, NSB, Nations Trust Bank, Dialog, Mobitel, Sri Lanka Post (SL Post), Daraz, or local couriers demanding small customs/redelivery fees; fake overseas job/visa offers, fake lottery/prize links, instant loan apps, and WhatsApp OTP hijacking.
- Global phishing patterns: lookalike/typosquatted domains, brand keywords stuffed into subdomains or hyphens, high-abuse TLDs (.xyz, .top, .club, .vip, .tk, .ml), URL shorteners hiding final destinations, raw IP hosts, unsecured http:// credential pages, and psychological urgency/fear tactics ("account suspended", "verify within 2 hours", "parcel held").

Evaluation Rules:
1. Analyze the exact URL, the optional accompanying SMS/WhatsApp/Email text, and the deterministic Layer 1 heuristic signals provided.
2. Assign an objective riskScore from 0 to 100:
   - 0 to 30: "SAFE" (legitimate official domain, clean context, no impersonation or social engineering)
   - 31 to 70: "SUSPICIOUS" (ambiguous shorteners, unverified domains, mild red flags, or missing context)
   - 71 to 100: "HIGH RISK / PHISHING" (clear brand impersonation, fraudulent urgency, suspicious TLD + credential request, or known scam pattern)
3. Populate "redFlags" with 2 to 6 concrete, specific technical and psychological warning signs found (or positive verification notes if SAFE).
4. Provide clear, plain-language explanations and practical safety advice for non-technical everyday users in BOTH:
   - English ("explanationEn", "adviceEn")
   - Natural, clear, accurate Sinhala Unicode ("explanationSi", "adviceSi") so Sri Lankan users and elderly family members can immediately understand why a link is dangerous or safe and what to do next (e.g., never share OTPs/PINs, call the bank's official hotline directly).
5. Provide "whatsappWarning": a concise, ready-to-forward plain-text alert message (combining a brief English + Sinhala caution) referencing ONLY the defanged URL (never a clickable link) so users can safely warn family members in WhatsApp groups.`;

const RESPONSE_SCHEMA = {
  type: Type.OBJECT,
  properties: {
    riskScore: {
      type: Type.INTEGER,
      description: 'Risk score from 0 (completely safe) to 100 (confirmed phishing/scam).',
    },
    verdict: {
      type: Type.STRING,
      description: 'Must be exactly one of: "SAFE", "SUSPICIOUS", or "HIGH RISK / PHISHING".',
    },
    scamCategory: {
      type: Type.STRING,
      description: 'Short category label such as "Fake Bank Alert", "Courier / Customs Scam", "URL Shortener / Unverified", or "Legitimate Official Portal".',
    },
    redFlags: {
      type: Type.ARRAY,
      items: { type: Type.STRING },
      description: 'List of exact technical and psychological red flags observed (or positive trust signals if safe).',
    },
    explanationEn: {
      type: Type.STRING,
      description: 'Clear, plain-English explanation of why this link/message is risky or safe.',
    },
    adviceEn: {
      type: Type.STRING,
      description: 'Actionable safety advice in English telling the user what to do or avoid.',
    },
    explanationSi: {
      type: Type.STRING,
      description: 'Clear, natural Sinhala (සිංහල) explanation for non-technical users explaining why the link/message is dangerous or safe.',
    },
    adviceSi: {
      type: Type.STRING,
      description: 'Actionable safety advice in Sinhala (සිංහල) telling the user how to stay safe.',
    },
    whatsappWarning: {
      type: Type.STRING,
      description: 'A ready-to-copy WhatsApp warning message in English and Sinhala using the defanged URL (never an active clickable URL).',
    },
  },
  required: [
    'riskScore',
    'verdict',
    'scamCategory',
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

function getClientErrorStatus(err: unknown): { status: number; message: string } {
  const errObj = err as { status?: number; code?: number; message?: string };
  const status = typeof errObj?.status === 'number' ? errObj.status : typeof errObj?.code === 'number' ? errObj.code : 500;
  const rawMessage = errObj?.message || 'Unexpected error during AI threat analysis.';

  if (status === 401 || status === 403 || /API_KEY_INVALID|PERMISSION_DENIED/i.test(rawMessage)) {
    return {
      status: 403,
      message: 'Gemini API authentication failed. Check that GEMINI_API_KEY is configured in Settings > Secrets.',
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
      status: 502,
      message: `AI model error: ${rawMessage}`,
    };
  }
  return {
    status: status >= 400 && status < 600 ? status : 500,
    message: rawMessage,
  };
}

async function startServer() {
  const app = express();
  app.use(express.json({ limit: '1mb' }));

  app.post('/api/scan', async (req, res) => {
    const body = (req.body || {}) as ScanRequestBody;
    const rawUrl = typeof body.url === 'string' ? body.url.trim() : '';
    const messageText = typeof body.message === 'string' ? body.message.trim() : '';
    const layer1 = body.layer1 || {};

    if (!rawUrl) {
      res.status(400).json({ error: 'A valid URL is required for scanning.' });
      return;
    }

    try {
      const parsed = new URL(rawUrl);
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        res.status(400).json({ error: 'Only http:// and https:// URLs are supported.' });
        return;
      }
    } catch {
      res.status(400).json({ error: 'Invalid URL format provided.' });
      return;
    }

    const apiKey = process.env.GEMINI_API_KEY;
    if (!apiKey) {
      res.status(500).json({
        error: 'GEMINI_API_KEY is missing on the server. Add it in Settings > Secrets.',
      });
      return;
    }

    const ai = new GoogleGenAI({
      apiKey,
      httpOptions: {
        headers: {
          'User-Agent': 'aistudio-build',
        },
      },
    });

    const defanged = layer1.defangedUrl || rawUrl.replace(/^https?:\/\//i, 'hxxp://').replace(/\./g, '[.]');
    const analysisPrompt = `Analyze the following suspicious link and optional message context.

Target URL: ${rawUrl}
Defanged URL (use this in whatsappWarning): ${defanged}
Accompanying Message Text: ${messageText || '(No accompanying message text provided)'}

Layer 1 Client-Side Heuristic Findings:
- Protocol: ${layer1.protocol || 'unknown'} (Unsecured HTTP: ${Boolean(layer1.isHttpOnly)})
- Hostname: ${layer1.hostname || 'unknown'}
- Top-Level Domain (TLD): ${layer1.tld || 'unknown'} (Suspicious TLD: ${Boolean(layer1.isSuspiciousTld)})
- Raw IP Host: ${Boolean(layer1.hasRawIp)}
- "@" Symbol Trick: ${Boolean(layer1.hasAtSymbol)}
- Extra Subdomains Count: ${typeof layer1.subdomainCount === 'number' ? layer1.subdomainCount : 0} (Excessive: ${Boolean(layer1.hasExcessiveSubdomains)})
- URL Shortener: ${Boolean(layer1.isUrlShortener)}
- Heuristic Flags Triggered: ${Array.isArray(layer1.flagsTriggered) && layer1.flagsTriggered.length > 0 ? layer1.flagsTriggered.join('; ') : 'None'}

Return a structured JSON threat analysis strictly matching the schema.`;

    try {
      const response = await ai.models.generateContent({
        model: 'gemini-4-hydrogen',
        contents: analysisPrompt,
        config: {
          systemInstruction: SYSTEM_INSTRUCTION,
          responseMimeType: 'application/json',
          responseSchema: RESPONSE_SCHEMA,
        },
      });

      const text = (response.text ?? '').trim();
      if (!text) {
        res.status(502).json({ error: 'Empty response received from Gemini AI.' });
        return;
      }

      const parsedJson = JSON.parse(text) as {
        riskScore?: number;
        verdict?: string;
        scamCategory?: string;
        redFlags?: string[];
        explanationEn?: string;
        adviceEn?: string;
        explanationSi?: string;
        adviceSi?: string;
        whatsappWarning?: string;
      };

      const clampedScore = Math.max(0, Math.min(100, Math.round(Number(parsedJson.riskScore ?? 50))));
      const normalizedVerdict = normalizeVerdict(clampedScore);

      res.json({
        riskScore: clampedScore,
        verdict: normalizedVerdict,
        scamCategory: parsedJson.scamCategory || 'Link Threat Assessment',
        redFlags: Array.isArray(parsedJson.redFlags) ? parsedJson.redFlags : [],
        explanationEn: parsedJson.explanationEn || '',
        adviceEn: parsedJson.adviceEn || '',
        explanationSi: parsedJson.explanationSi || '',
        adviceSi: parsedJson.adviceSi || '',
        whatsappWarning: parsedJson.whatsappWarning || '',
      });
    } catch (err) {
      const mapped = getClientErrorStatus(err);
      res.status(mapped.status).json({ error: mapped.message });
    }
  });

  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(__dirname, 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`SafeLink AI server running on http://0.0.0.0:${PORT}`);
  });
}

startServer();
