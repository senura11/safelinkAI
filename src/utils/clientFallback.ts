import type { Layer1Result, Layer2Result, RedirectTraceResult } from '../types/scanner';
import { runLayer1Heuristics } from './heuristics';

const BRAND_DOMAIN_MAP: Array<{ keyword: string; label: string; officialDomains: string[] }> = [
  { keyword: 'sampath', label: 'Sampath Bank', officialDomains: ['sampath.lk', 'sampathvishwa.com'] },
  { keyword: 'boc', label: 'Bank of Ceylon (BOC)', officialDomains: ['boc.lk', 'bocsmartonline.lk'] },
  { keyword: 'combank', label: 'Commercial Bank', officialDomains: ['combank.lk', 'combank.net'] },
  { keyword: 'commercial', label: 'Commercial Bank', officialDomains: ['combank.lk', 'combank.net'] },
  { keyword: 'hnb', label: 'Hatton National Bank (HNB)', officialDomains: ['hnb.net', 'hnb.lk'] },
  { keyword: 'seylan', label: 'Seylan Bank', officialDomains: ['seylan.lk'] },
  { keyword: 'nsb', label: 'National Savings Bank', officialDomains: ['nsb.lk'] },
  { keyword: 'dialog', label: 'Dialog Axiata', officialDomains: ['dialog.lk'] },
  { keyword: 'mobitel', label: 'SLT-Mobitel', officialDomains: ['mobitel.lk', 'sltmobitel.lk'] },
  { keyword: 'slpost', label: 'Sri Lanka Post', officialDomains: ['slpost.gov.lk'] },
  { keyword: 'daraz', label: 'Daraz', officialDomains: ['daraz.lk'] },
  { keyword: 'paypal', label: 'PayPal', officialDomains: ['paypal.com'] },
  { keyword: 'amazon', label: 'Amazon', officialDomains: ['amazon.com'] },
  { keyword: 'netflix', label: 'Netflix', officialDomains: ['netflix.com'] },
  { keyword: 'dhl', label: 'DHL', officialDomains: ['dhl.com'] },
  { keyword: 'fedex', label: 'FedEx', officialDomains: ['fedex.com'] },
];

const URGENCY_PATTERN =
  /\b(urgent|immediately|verify|suspended|blocked|locked|otp|pin|cvv|customs|fee|parcel|redelivery|winner|prize|claim|kyc|expire|24\s*hours?)\b/i;

function matchesOfficialDomain(hostname: string, officialDomains: string[]): boolean {
  const host = hostname.toLowerCase();
  return officialDomains.some((dom) => host === dom || host.endsWith(`.${dom}`));
}

export function runClientFallbackAnalysis({
  url,
  message,
  layer1,
  hasScreenshot,
  redirectTrace,
  fallbackReason,
  mode = 'preview',
}: {
  url: string;
  message: string;
  layer1: Layer1Result;
  hasScreenshot: boolean;
  redirectTrace?: RedirectTraceResult;
  fallbackReason?: string;
  mode?: 'preview' | 'ai-fallback';
}): Layer2Result {
  const lowerUrl = url.toLowerCase();
  const lowerMsg = message.toLowerCase();
  const finalRedirectUrl = redirectTrace?.finalUrl || '';
  const combined = `${lowerUrl} ${finalRedirectUrl.toLowerCase()} ${lowerMsg}`;
  const isAiErrorFallback = mode === 'ai-fallback';

  if (layer1.isScreenshotOnly) {
    return {
      riskScore: 55,
      verdict: 'SUSPICIOUS',
      scamCategory: isAiErrorFallback
        ? 'Screenshot Fallback Mode (AI Unavailable)'
        : 'Screenshot Preview Fallback (Offline Mode)',
      extractedText: message.trim(),
      extractedUrl: '',
      redirectTrace,
      domainAge: layer1.domainAge,
      analysisEngine: 'Local Heuristic Fallback',
      fallbackReason,
      redFlags: [
        isAiErrorFallback
          ? 'AI Vision models (Gemini 3.5 & Gemini 4 Hydrogen) returned an error; local fallback safety mode is active.'
          : 'Running in local preview heuristic mode because /api/analyze is not mounted in static preview.',
        'Local fallback cannot OCR text directly inside uploaded images. Paste any visible link or text from the screenshot above to inspect it immediately.',
        'Never click links, scan unknown QR codes, or share OTPs shown in unsolicited SMS or WhatsApp screenshots.',
      ],
      explanationEn: isAiErrorFallback
        ? 'The cloud AI Vision models (Gemini 3.5 and Gemini 4 Hydrogen) encountered a temporary error, so SafeLink AI switched to the local fallback system. Local fallback cannot read pixels inside screenshots directly—please paste the visible URL or message text into the scanner box or retry the AI scan shortly.'
        : 'Your browser preview is currently running in local heuristic fallback mode, which cannot read text inside uploaded images directly. Deploy with the Cloudflare Pages Function (/api/analyze) and GEMINI_API_KEY to enable full Multimodal AI Vision scanning, or paste the suspicious link from the screenshot above.',
      adviceEn:
        'Do not trust unsolicited banking, parcel, or prize screenshots. Paste any visible URL directly into the scanner box or verify via official company apps.',
      explanationSi: isAiErrorFallback
        ? 'AI විශ්ලේෂණ සේවාව (Gemini 3.5 / Gemini 4 Hydrogen) තාවකාලික දෝෂයක් හේතුවෙන් ක්‍රියාත්මක නොවූ බැවින් ආරක්ෂිත Fallback පද්ධතිය සක්‍රීය විය. පින්තූරයේ ඇති සැක සහිත සබැඳිය (URL) හෝ පණිවිඩය ඉහත කොටුවේ paste කර පරීක්ෂා කළ හැක.'
        : 'මෙම පෙරදසුන් අවස්ථාවේදී පින්තූර තුළ ඇති අකුරු AI හරහා කියවීමේ සේවාව (/api/analyze) සක්‍රීය නොමැත. පින්තූරයේ ඇති සැක සහිත සබැඳිය (URL) හෝ පණිවිඩය ඉහත කොටුවේ paste කර පරීක්ෂා කළ හැක.',
      adviceSi:
        'නොදන්නා SMS හෝ WhatsApp screenshot වල ඇති සබැඳි ක්ලික් කිරීමෙන් හෝ OTP අංක ලබා දීමෙන් වළකින්න. නිල බැංකු යෙදුමෙන් හෝ දුරකථන අංකයෙන් තහවුරු කරගන්න.',
      whatsappWarning:
        'CAUTION / අවවාදයයි: Do not trust unverified SMS/WhatsApp screenshots asking for logins, fees, or OTPs. සැක සහිත පණිවිඩවල ඇති සබැඳි ක්ලික් කර OTP ලබා නොදෙන්න.',
    };
  }

  let score = 8;
  const redFlags: string[] = [];

  if (layer1.isHttpOnly) {
    score += 24;
    redFlags.push('Uses unencrypted HTTP instead of HTTPS, exposing submitted credentials or data.');
  }
  if (layer1.hasRawIp) {
    score += 36;
    redFlags.push(`Uses a raw IP address (${layer1.hostname}) instead of a registered domain name.`);
  }
  if (layer1.hasAtSymbol) {
    score += 32;
    redFlags.push('Contains an "@" credential-masking trick in the URL authority section.');
  }
  if (layer1.isSuspiciousTld) {
    score += 24;
    redFlags.push(`Uses a high-abuse disposable domain extension (${layer1.tld}).`);
  }
  if (layer1.isUrlShortener) {
    score += 28;
    redFlags.push('Uses a public URL shortener that conceals the true destination domain.');
  }
  if (layer1.hasExcessiveSubdomains) {
    score += 18;
    redFlags.push('Contains nested subdomains commonly used to spoof legitimate brand names.');
  }

  if (redirectTrace?.blockedReason) {
    score += 35;
    redFlags.push(redirectTrace.blockedReason);
  } else if (redirectTrace?.redirected && redirectTrace.finalUrl) {
    const hopCount = Math.max(1, redirectTrace.hops.length - 1);
    redFlags.push(
      `Redirects across ${hopCount} hop${hopCount === 1 ? '' : 's'} to ${redirectTrace.defangedFinalUrl}.`
    );
    try {
      const destLayer1 = runLayer1Heuristics(redirectTrace.finalUrl);
      if (destLayer1.hasRawIp && !layer1.hasRawIp) {
        score += 32;
        redFlags.push(`Redirect destination uses a raw IP address (${destLayer1.hostname}).`);
      }
      if (destLayer1.isSuspiciousTld && !layer1.isSuspiciousTld) {
        score += 24;
        redFlags.push(`Redirect destination uses a high-abuse domain extension (${destLayer1.tld}).`);
      }
      if (destLayer1.isHttpOnly && !layer1.isHttpOnly) {
        score += 20;
        redFlags.push('Redirect destination downgrades to unencrypted HTTP.');
      }
    } catch {
      // Ignore unparseable redirect URL
    }
  }

  const domainAge = layer1.domainAge;
  if (domainAge?.status === 'CRITICAL' && domainAge.ageDays !== null) {
    score += 36;
    redFlags.push(`Newly Registered Domain (Only ${domainAge.ageDays} days old)`);
  } else if (domainAge?.status === 'WARNING') {
    score += 16;
    redFlags.push(
      `Recently Registered Domain (${domainAge.formattedAge}, registered ${domainAge.registeredDate})`
    );
  }

  let impersonatedBrand: string | null = null;
  let matchesKnownOfficial = false;
  let destinationHost = '';
  if (redirectTrace?.finalUrl) {
    try {
      destinationHost = new URL(redirectTrace.finalUrl).hostname.toLowerCase();
    } catch {
      destinationHost = '';
    }
  }

  for (const brand of BRAND_DOMAIN_MAP) {
    const officialMatch =
      matchesOfficialDomain(layer1.hostname, brand.officialDomains) ||
      (destinationHost ? matchesOfficialDomain(destinationHost, brand.officialDomains) : false);
    if (officialMatch) {
      matchesKnownOfficial = true;
    } else if (combined.includes(brand.keyword)) {
      impersonatedBrand = brand.label;
      score += 38;
      redFlags.push(
        `References ${brand.label} while pointing to an unrelated domain (${destinationHost || layer1.hostname}).`
      );
      break;
    }
  }

  if (URGENCY_PATTERN.test(combined) && !matchesKnownOfficial) {
    score += 22;
    redFlags.push(
      'Contains urgency, account-suspension, fee, or OTP/credential lure phrasing typical of social engineering.'
    );
  }

  if (hasScreenshot) {
    redFlags.push(
      isAiErrorFallback
        ? 'Fallback mode inspected the typed URL/text and RDAP/redirect evidence; image vision was skipped due to an AI service error.'
        : 'Preview fallback analyzed the typed URL/text locally; deploy /api/analyze on Cloudflare Pages for full image vision.'
    );
  }

  const finalScore = Math.max(0, Math.min(100, score));
  const verdict =
    finalScore <= 30 ? 'SAFE' : finalScore <= 70 ? 'SUSPICIOUS' : 'HIGH RISK / PHISHING';

  if (redFlags.length === 0) {
    redFlags.push(
      'Uses encrypted HTTPS transport with a clean domain structure.',
      domainAge?.status === 'TRUSTED'
        ? `Established domain registered on ${domainAge.registeredDate} (${domainAge.formattedAge}).`
        : 'No raw IP host, "@" masking, suspicious TLD, or URL shortener signals detected.'
    );
  }

  const suffix = isAiErrorFallback ? 'Heuristic Fallback' : 'Preview Heuristic';
  const scamCategory =
    verdict === 'HIGH RISK / PHISHING'
      ? impersonatedBrand
        ? `Suspected ${impersonatedBrand} Impersonation (${suffix})`
        : `High-Risk Phishing Pattern (${suffix})`
      : verdict === 'SUSPICIOUS'
        ? `Suspicious Link Signals (${suffix})`
        : matchesKnownOfficial
          ? `Verified Official Brand Domain (${suffix})`
          : `Low-Risk Structure (${suffix})`;

  const explanationEn =
    verdict === 'HIGH RISK / PHISHING'
      ? `Fallback threat heuristics flagged multiple high-risk phishing indicators on ${layer1.defangedUrl}. Attackers frequently combine lookalike domains, newly registered sites, insecure extensions, or urgency traps to steal passwords and OTPs.`
      : verdict === 'SUSPICIOUS'
        ? `This link (${layer1.defangedUrl}) shows warning signals such as a shortened URL, unverified domain, or suspicious wording. Do not enter personal or banking details without verifying the sender independently.`
        : `No structural phishing signals were detected on ${layer1.defangedUrl}. Always double-check the exact domain spelling before signing in.`;

  const adviceEn =
    verdict === 'SAFE'
      ? 'Confirm you recognize the exact domain spelling and never share OTPs or PINs unexpectedly.'
      : 'Do not click this link or submit passwords, card details, or OTP codes. Contact the organization directly using its official website or hotline.';

  const explanationSi =
    verdict === 'HIGH RISK / PHISHING'
      ? `Fallback ආරක්ෂක පරීක්ෂාව මගින් මෙම සබැඳිය (${layer1.defangedUrl}) තුළ ඉහළ අවදානම් වංචනික ලක්ෂණ කිහිපයක් හඳුනාගෙන ඇත. ව්‍යාජ වෙබ් අඩවි මගින් ඔබගේ මුරපද, බැංකු තොරතුරු සහ OTP අංක සොරාගැනීමට උත්සාහ කරයි.`
      : verdict === 'SUSPICIOUS'
        ? `මෙම සබැඳිය (${layer1.defangedUrl}) පිළිබඳව සැක සහිත සංඥා කිහිපයක් ඇත. මෙහි සැබෑ මූලාශ්‍රය තහවුරු කර ගන්නා තෙක් කිසිදු පෞද්ගලික හෝ බැංකු තොරතුරක් ඇතුළත් නොකරන්න.`
        : `මෙම සබැඳියෙහි (${layer1.defangedUrl}) මූලික ව්‍යුහාත්මක අවදානමක් හමු නොවීය. එහෙත් පිවිසීමට පෙර නිල වෙබ් ලිපිනය නිවැරදි දැයි පරීක්ෂා කරන්න.`;

  const adviceSi =
    verdict === 'SAFE'
      ? 'වෙබ් ලිපිනය නිවැරදි දැයි තහවුරු කර ගන්න. කිසිවිටෙකත් OTP හෝ PIN අංක නොදන්නා අයට ලබා නොදෙන්න.'
      : 'මෙම සබැඳිය ක්ලික් කිරීමෙන් හෝ OTP, මුරපද, සහ කාඩ්පත් තොරතුරු ඇතුළත් කිරීමෙන් වළකින්න. නිල දුරකථන අංකයෙන් විමසා තහවුරු කරගන්න.';

  const whatsappWarning =
    verdict === 'SAFE'
      ? `SafeLink Check: ${layer1.defangedUrl} passed structural & fallback checks (Score: ${finalScore}/100). Always verify before entering credentials.`
      : `SCAM ALERT / වංචනික අනතුරු ඇඟවීම: Do not open ${layer1.defangedUrl} (Risk: ${finalScore}/100). Never share OTPs or banking details. මෙම සැක සහිත සබැඳිය ක්ලික් නොකරන්න, OTP ලබා නොදෙන්න.`;

  return {
    riskScore: finalScore,
    verdict,
    scamCategory,
    extractedText: '',
    extractedUrl: '',
    redirectTrace,
    domainAge: layer1.domainAge,
    analysisEngine: 'Local Heuristic Fallback',
    fallbackReason,
    redFlags,
    explanationEn,
    adviceEn,
    explanationSi,
    adviceSi,
    whatsappWarning,
  };
}
