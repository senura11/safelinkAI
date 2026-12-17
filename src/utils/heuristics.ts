import type { DomainAgeResult, HeuristicCheckItem, Layer1Result } from '../types/scanner';

const SUSPICIOUS_TLDS = new Set([
  '.xyz',
  '.top',
  '.club',
  '.vip',
  '.tk',
  '.ml',
  '.ga',
  '.cf',
  '.gq',
  '.buzz',
  '.work',
  '.click',
  '.loan',
  '.win',
  '.icu',
  '.cam',
  '.rest',
  '.cfd',
  '.sbs',
  '.shop',
  '.online',
]);

const URL_SHORTENERS = new Set([
  'bit.ly',
  'tinyurl.com',
  't.co',
  'goo.gl',
  'ow.ly',
  'is.gd',
  'buff.ly',
  'rebrand.ly',
  'cutt.ly',
  'rb.gy',
  'shorturl.at',
  'tiny.cc',
  'lnkd.in',
  's.id',
]);

const MULTI_PART_PUBLIC_SUFFIXES = new Set([
  'co.uk',
  'org.uk',
  'gov.uk',
  'ac.uk',
  'com.lk',
  'org.lk',
  'gov.lk',
  'ac.lk',
  'edu.lk',
  'net.lk',
  'sch.lk',
  'com.au',
  'co.in',
  'com.sg',
]);

export interface UrlValidationResult {
  valid: boolean;
  parsed?: URL;
  error?: string;
  canPrependProtocol?: boolean;
}

export function validateUrlInput(rawInput: string): UrlValidationResult {
  const trimmed = rawInput.trim();
  if (!trimmed) {
    return {
      valid: false,
      error: 'Please paste a URL to scan before continuing.',
    };
  }

  if (/\s/.test(trimmed)) {
    return {
      valid: false,
      error: 'URLs cannot contain spaces. Paste only the web link into the URL field.',
    };
  }

  const hasExplicitScheme = /^[a-zA-Z][a-zA-Z\d+\-.]*:\/\//.test(trimmed);
  if (!hasExplicitScheme) {
    const looksLikeDomain = /^[a-zA-Z0-9-]+(\.[a-zA-Z0-9-]+)+([/?#].*)?$/.test(trimmed);
    return {
      valid: false,
      canPrependProtocol: looksLikeDomain,
      error: looksLikeDomain
        ? 'Include http:// or https:// at the start of the link so we can verify encryption.'
        : 'Invalid URL format. Enter a complete link like https://example.com or http://suspicious-link.xyz.',
    };
  }

  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return {
        valid: false,
        error: `Unsupported protocol "${parsed.protocol}". Only http:// and https:// web links can be scanned.`,
      };
    }

    const hostname = parsed.hostname;
    if (!hostname) {
      return {
        valid: false,
        error: 'The link is missing a valid domain name or IP address.',
      };
    }

    const isIpv4 = /^(\d{1,3}\.){3}\d{1,3}$/.test(hostname);
    const isIpv6 = hostname.startsWith('[') && hostname.endsWith(']');
    if (!isIpv4 && !isIpv6 && !hostname.includes('.')) {
      return {
        valid: false,
        error: 'Enter a complete domain name with an extension (for example, .com, .lk, or .xyz).',
      };
    }

    if (isIpv4) {
      const octets = hostname.split('.').map(Number);
      if (octets.some((o) => Number.isNaN(o) || o < 0 || o > 255)) {
        return {
          valid: false,
          error: 'The IP address in this URL contains an invalid number.',
        };
      }
    }

    return { valid: true, parsed };
  } catch {
    return {
      valid: false,
      error: 'Invalid URL format. Check for typos or paste the full link starting with http:// or https://.',
    };
  }
}

export function defangUrl(rawUrl: string): string {
  const trimmed = rawUrl.trim();
  try {
    const parsed = new URL(trimmed);
    const safeProto = parsed.protocol === 'https:' ? 'hxxps://' : parsed.protocol === 'http:' ? 'hxxp://' : `${parsed.protocol.replace(':', '')}://`;
    const defangedHost = parsed.hostname.replace(/\./g, '[.]');
    const portPart = parsed.port ? `:${parsed.port}` : '';
    const authPart = parsed.username ? `${parsed.username}${parsed.password ? `:${parsed.password}` : ''}@` : '';
    return `${safeProto}${authPart}${defangedHost}${portPart}${parsed.pathname}${parsed.search}${parsed.hash}`;
  } catch {
    return trimmed
      .replace(/^https:\/\//i, 'hxxps://')
      .replace(/^http:\/\//i, 'hxxp://')
      .replace(/\./g, '[.]');
  }
}

export function runLayer1Heuristics(rawUrl: string): Layer1Result {
  const parsed = new URL(rawUrl.trim());
  const protocol = parsed.protocol.toLowerCase();
  const hostname = parsed.hostname.toLowerCase();
  const isHttpOnly = protocol === 'http:';

  const isIpv4 = /^(\d{1,3}\.){3}\d{1,3}$/.test(hostname);
  const isIpv6 = hostname.startsWith('[') && hostname.endsWith(']');
  const hasRawIp = isIpv4 || isIpv6;

  // Check for '@' userinfo obfuscation before path/query/hash
  const authoritySection = rawUrl.trim().replace(/^https?:\/\//i, '').split(/[/?#]/)[0] ?? '';
  const hasAtSymbol = authoritySection.includes('@') || Boolean(parsed.username);

  // Extract TLD & subdomain count
  let tld = 'N/A (Raw IP)';
  let subdomainCount = 0;

  if (!hasRawIp) {
    const labels = hostname.split('.').filter(Boolean);
    const lastOne = labels[labels.length - 1] ?? '';
    const lastTwo = labels.length >= 2 ? `${labels[labels.length - 2]}.${lastOne}` : lastOne;
    tld = `.${lastOne}`;

    const rootPartsCount = MULTI_PART_PUBLIC_SUFFIXES.has(lastTwo) ? 3 : 2;
    const rawSubdomains = Math.max(0, labels.length - rootPartsCount);
    // Ignore a single standard "www" prefix when counting suspicious subdomain depth
    subdomainCount = labels[0] === 'www' && rawSubdomains >= 1 ? rawSubdomains - 1 : rawSubdomains;
  }

  const hasExcessiveSubdomains = subdomainCount >= 2;
  const isSuspiciousTld = !hasRawIp && SUSPICIOUS_TLDS.has(tld);
  const cleanHostForShortener = hostname.replace(/^www\./, '');
  const isUrlShortener = URL_SHORTENERS.has(cleanHostForShortener);

  const checks: HeuristicCheckItem[] = [
    {
      id: 'ssl-protocol',
      label: 'Transport & SSL Protocol',
      status: isHttpOnly ? 'fail' : 'pass',
      value: isHttpOnly ? 'HTTP (Unencrypted)' : 'HTTPS (Encrypted)',
      detail: isHttpOnly
        ? 'Uses unsecured http:// instead of https://. Any data or passwords entered can be intercepted.'
        : 'Uses HTTPS encryption in transit (note: phishing sites can still obtain free SSL certificates).',
    },
    {
      id: 'raw-ip',
      label: 'Host Identity (Domain vs IP)',
      status: hasRawIp ? 'fail' : 'pass',
      value: hasRawIp ? `Raw IP (${hostname})` : hostname,
      detail: hasRawIp
        ? 'Uses a raw numeric IP address instead of a legitimate domain name, a common tactic to evade domain blocks.'
        : 'Resolves through a named domain rather than a raw IP address.',
    },
    {
      id: 'at-symbol',
      label: 'Credential / @ Masking',
      status: hasAtSymbol ? 'fail' : 'pass',
      value: hasAtSymbol ? '"@" Detected in Host' : 'None Detected',
      detail: hasAtSymbol
        ? 'Contains an "@" symbol in the authority section, which browsers interpret as userinfo to disguise the real target host.'
        : 'No "@" userinfo redirection tricks detected in the URL authority.',
    },
    {
      id: 'subdomain-depth',
      label: 'Subdomain Structure',
      status: hasExcessiveSubdomains ? 'warn' : 'pass',
      value: `${subdomainCount} Extra Subdomain${subdomainCount === 1 ? '' : 's'}`,
      detail: hasExcessiveSubdomains
        ? 'Multiple nested subdomains detected; attackers often prepend trusted brand names ahead of an unrelated domain.'
        : 'Subdomain depth falls within normal single-domain bounds.',
    },
    {
      id: 'domain-tld',
      label: 'Top-Level Domain (TLD)',
      status: isSuspiciousTld ? 'fail' : hasRawIp ? 'warn' : 'pass',
      value: tld,
      detail: isSuspiciousTld
        ? `The ${tld} extension has a high abuse rate in low-cost disposable phishing campaigns.`
        : hasRawIp
          ? 'No TLD present because the host is a raw IP address.'
          : `Standard ${tld} domain extension (always verify the full domain spelling for lookalikes).`,
    },
    {
      id: 'url-shortener',
      label: 'URL Shortener Detection',
      status: isUrlShortener ? 'warn' : 'pass',
      value: isUrlShortener ? `Shortener (${cleanHostForShortener})` : 'Direct Link',
      detail: isUrlShortener
        ? 'Uses a link-shortening service that obscures the final destination until clicked.'
        : 'Not a recognized public URL shortening service.',
    },
  ];

  const flagsTriggered = checks
    .filter((item) => item.status !== 'pass')
    .map((item) => `${item.label}: ${item.value}`);

  return {
    inputMode: 'url',
    normalizedUrl: parsed.toString(),
    defangedUrl: defangUrl(parsed.toString()),
    protocol,
    hostname,
    tld,
    subdomainCount,
    hasRawIp,
    hasAtSymbol,
    isSuspiciousTld,
    isUrlShortener,
    isHttpOnly,
    hasExcessiveSubdomains,
    checks,
    flagsTriggered,
  };
}

export function extractFirstUrlFromText(rawText: string): string | null {
  const match = rawText.match(/https?:\/\/[^\s"'<>()]+/i);
  if (!match) return null;
  // Strip trailing punctuation often glued to URLs in SMS/WhatsApp prose
  const cleaned = match[0].replace(/[.,;:!?)\]]+$/, '');
  const check = validateUrlInput(cleaned);
  return check.valid ? cleaned : null;
}

export function defangTextPreview(rawText: string, maxLen = 90): string {
  const collapsed = rawText.replace(/\s+/g, ' ').trim();
  const defanged = collapsed.replace(/https?:\/\/[^\s"'<>()]+/gi, (m) => defangUrl(m));
  if (defanged.length <= maxLen) return defanged;
  return `${defanged.slice(0, maxLen - 1)}…`;
}

export function createTextOnlyLayer1(
  rawText: string,
  inputMode: 'text' | 'qr' = 'text'
): Layer1Result {
  const trimmed = rawText.trim();
  const hasUrgency =
    /\b(urgent|immediately|verify|suspended|blocked|locked|expire|24\s*hours?|2\s*hours?|act\s*now|final\s*notice)\b/i.test(
      trimmed
    );
  const hasCredentialLure =
    /\b(otp|pin|cvv|password|passcode|kyc|card\s*details|bank\s*account|login|sign\s*in)\b/i.test(
      trimmed
    );
  const hasFinancialLure =
    /\b(customs|clearance\s*fee|parcel|redelivery|winner|prize|lottery|claim|reward|refund|loan|transfer)\b/i.test(
      trimmed
    );
  const hasBrandMention =
    /\b(sampath|vishwa|boc|bank\s*of\s*ceylon|combank|commercial\s*bank|hnb|seylan|nsb|dialog|mobitel|sl\s*post|sri\s*lanka\s*post|daraz|paypal|amazon|netflix|dhl|fedex)\b/i.test(
      trimmed
    );

  const checks: HeuristicCheckItem[] = [
    {
      id: 'text-urgency',
      label: 'Urgency & Pressure Tactics',
      status: hasUrgency ? 'fail' : 'pass',
      value: hasUrgency ? 'Pressure Language Detected' : 'None Detected',
      detail: hasUrgency
        ? 'Contains time-pressure or account-suspension wording commonly used to force hasty clicks.'
        : 'No classic urgency or deadline-threat keywords detected.',
    },
    {
      id: 'text-credentials',
      label: 'OTP / Password / Card Lure',
      status: hasCredentialLure ? 'fail' : 'pass',
      value: hasCredentialLure ? 'Sensitive Info Requested' : 'None Detected',
      detail: hasCredentialLure
        ? 'References OTP codes, PINs, KYC updates, passwords, or payment details.'
        : 'No explicit request for OTPs, PINs, or login credentials detected.',
    },
    {
      id: 'text-financial',
      label: 'Fee / Prize / Parcel Hook',
      status: hasFinancialLure ? 'warn' : 'pass',
      value: hasFinancialLure ? 'Financial / Delivery Lure' : 'None Detected',
      detail: hasFinancialLure
        ? 'Mentions customs fees, held parcels, prizes, or sudden financial claims.'
        : 'No delivery-fee, prize, or financial-claim hook detected.',
    },
    {
      id: 'text-brand',
      label: 'Brand & Institution Mention',
      status: hasBrandMention ? 'warn' : 'pass',
      value: hasBrandMention ? 'Known Brand Referenced' : 'No Major Brand Named',
      detail: hasBrandMention
        ? 'Mentions a commonly impersonated Sri Lankan or global bank, courier, or service—verify through official apps only.'
        : 'Does not reference a commonly spoofed banking or courier brand.',
    },
  ];

  const flagsTriggered = checks
    .filter((c) => c.status !== 'pass')
    .map((c) => `${c.label}: ${c.value}`);

  return {
    inputMode,
    normalizedUrl: '',
    defangedUrl: `${inputMode === 'qr' ? 'QR Text: ' : 'Message: '}${defangTextPreview(trimmed, 76)}`,
    protocol: inputMode === 'qr' ? 'qr-text' : 'text',
    hostname: inputMode === 'qr' ? 'QR Code Payload' : 'SMS / Message Text',
    tld: 'N/A',
    subdomainCount: 0,
    hasRawIp: false,
    hasAtSymbol: false,
    isSuspiciousTld: false,
    isUrlShortener: false,
    isHttpOnly: false,
    hasExcessiveSubdomains: false,
    isTextOnly: true,
    checks,
    flagsTriggered,
  };
}

export function createScreenshotOnlyLayer1(screenshotName = 'Uploaded Screenshot'): Layer1Result {
  return {
    inputMode: 'screenshot',
    normalizedUrl: '',
    defangedUrl: `Screenshot: ${screenshotName}`,
    protocol: 'image',
    hostname: screenshotName,
    tld: 'N/A',
    subdomainCount: 0,
    hasRawIp: false,
    hasAtSymbol: false,
    isSuspiciousTld: false,
    isUrlShortener: false,
    isHttpOnly: false,
    hasExcessiveSubdomains: false,
    isScreenshotOnly: true,
    checks: [
      {
        id: 'screenshot-vision',
        label: 'Multimodal Screenshot Inspection',
        status: 'warn',
        value: screenshotName,
        detail: 'Analyzing visible text, sender details, and embedded links directly from the uploaded screenshot.',
      },
    ],
    flagsTriggered: [],
  };
}

export function applyDomainAgeToLayer1(
  layer1: Layer1Result,
  domainAge: DomainAgeResult
): Layer1Result {
  const existingChecks = layer1.checks.filter((c) => c.id !== 'domain-age');
  const existingFlags = layer1.flagsTriggered.filter(
    (f) =>
      !f.startsWith('Domain Age & Registration') &&
      !f.startsWith('Newly Registered Domain') &&
      !f.startsWith('Recently Registered Domain')
  );

  let ageCheck: HeuristicCheckItem;
  const extraFlags: string[] = [];

  if (domainAge.status === 'CRITICAL' && domainAge.ageDays !== null) {
    ageCheck = {
      id: 'domain-age',
      label: 'Domain Age & Registration (RDAP)',
      status: 'fail',
      value: domainAge.formattedAge,
      detail: `Newly Registered Domain (Only ${domainAge.ageDays} days old, registered ${domainAge.registeredDate}). Phishing campaigns frequently use brand-new domains.`,
    };
    extraFlags.push(`Newly Registered Domain (Only ${domainAge.ageDays} days old)`);
  } else if (domainAge.status === 'WARNING') {
    ageCheck = {
      id: 'domain-age',
      label: 'Domain Age & Registration (RDAP)',
      status: 'warn',
      value: domainAge.formattedAge,
      detail: `Recently registered on ${domainAge.registeredDate}. Verify domain ownership before entering passwords or OTPs.`,
    };
    extraFlags.push(`Recently Registered Domain (${domainAge.formattedAge})`);
  } else if (domainAge.status === 'TRUSTED') {
    ageCheck = {
      id: 'domain-age',
      label: 'Domain Age & Registration (RDAP)',
      status: 'pass',
      value: domainAge.formattedAge,
      detail: `Established domain registered on ${domainAge.registeredDate} (${domainAge.ageDays} days old).`,
    };
  } else {
    ageCheck = {
      id: 'domain-age',
      label: 'Domain Age & Registration (RDAP)',
      status: 'pass',
      value: domainAge.formattedAge,
      detail: domainAge.unavailableReason || 'Registry data unavailable for this top-level domain.',
    };
  }

  return {
    ...layer1,
    domainAge,
    checks: [...existingChecks, ageCheck],
    flagsTriggered: [...existingFlags, ...extraFlags],
  };
}


