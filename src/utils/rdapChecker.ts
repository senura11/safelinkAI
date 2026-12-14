import type { DomainAgeResult } from '../types/scanner';

const MULTI_PART_SUFFIXES = new Set([
  'co.uk',
  'org.uk',
  'gov.uk',
  'ac.uk',
  'net.uk',
  'com.lk',
  'org.lk',
  'gov.lk',
  'ac.lk',
  'edu.lk',
  'net.lk',
  'sch.lk',
  'com.au',
  'net.au',
  'org.au',
  'co.in',
  'net.in',
  'org.in',
  'com.sg',
  'co.jp',
  'ne.jp',
  'or.jp',
  'com.br',
  'com.mx',
  'co.nz',
  'co.za',
]);

const RDAP_TIMEOUT_MS = 5000;

export function extractRootDomain(rawInput: string): {
  hostname: string;
  rootDomain: string;
  isRawIp: boolean;
} {
  let clean = rawInput.trim();
  if (!clean) {
    return { hostname: '', rootDomain: '', isRawIp: false };
  }

  if (!/^[a-zA-Z][a-zA-Z\d+\-.]*:\/\//.test(clean)) {
    clean = `https://${clean}`;
  }

  let hostname = '';
  try {
    const parsed = new URL(clean);
    hostname = parsed.hostname.toLowerCase().replace(/^www\./, '');
  } catch {
    hostname = rawInput
      .trim()
      .replace(/^https?:\/\//i, '')
      .replace(/^www\./i, '')
      .split(/[/?#:]/)[0]
      .toLowerCase();
  }

  const isIpv4 = /^(\d{1,3}\.){3}\d{1,3}$/.test(hostname);
  const isIpv6 = hostname.startsWith('[') || hostname.includes(':');
  if (isIpv4 || isIpv6) {
    return { hostname, rootDomain: hostname, isRawIp: true };
  }

  const labels = hostname.split('.').filter(Boolean);
  if (labels.length <= 2) {
    return { hostname, rootDomain: hostname, isRawIp: false };
  }

  const lastTwo = `${labels[labels.length - 2]}.${labels[labels.length - 1]}`;
  const rootLabelCount = MULTI_PART_SUFFIXES.has(lastTwo) ? 3 : 2;
  const rootDomain = labels.slice(-rootLabelCount).join('.');

  return { hostname, rootDomain, isRawIp: false };
}

export function formatDomainAge(ageDays: number, registeredDate: Date, now: Date): string {
  if (ageDays < 30) {
    return `${ageDays} Day${ageDays === 1 ? '' : 's'} Old`;
  }

  if (ageDays < 365) {
    const months = Math.floor(ageDays / 30);
    const remDays = ageDays % 30;
    if (remDays === 0) {
      return `${months} Month${months === 1 ? '' : 's'} Old`;
    }
    return `${months} Month${months === 1 ? '' : 's'}, ${remDays} Day${remDays === 1 ? '' : 's'} Old`;
  }

  let years = now.getUTCFullYear() - registeredDate.getUTCFullYear();
  let months = now.getUTCMonth() - registeredDate.getUTCMonth();
  if (now.getUTCDate() < registeredDate.getUTCDate()) {
    months -= 1;
  }
  if (months < 0) {
    years -= 1;
    months += 12;
  }

  if (years <= 0) {
    const fallbackMonths = Math.max(1, Math.floor(ageDays / 30));
    return `${fallbackMonths} Month${fallbackMonths === 1 ? '' : 's'} Old`;
  }

  if (months > 0) {
    return `${years} Year${years === 1 ? '' : 's'}, ${months} Month${months === 1 ? '' : 's'} Old`;
  }
  return `${years} Year${years === 1 ? '' : 's'} Old`;
}

function buildUnavailableResult(domain: string, reason: string): DomainAgeResult {
  const displayDomain = domain || 'Unknown Domain';
  return {
    domain: displayDomain,
    status: 'UNAVAILABLE',
    badgeLabel: 'REGISTRY DATA UNAVAILABLE',
    ageDays: null,
    formattedAge: 'Registry Data Unavailable for this TLD',
    registeredDate: null,
    summaryForAi: `RDAP Domain Age (${displayDomain}): Registry Data Unavailable for this TLD.`,
    sinhalaNote:
      'මෙම වසම (.tld) සඳහා ලියාපදිංචි දින තොරතුරු RDAP පද්ධතියෙන් ලබාගත නොහැක. සම්පූර්ණ වෙබ් ලිපිනය හොඳින් පරීක්ෂා කරන්න.',
    unavailableReason: reason,
  };
}

interface RdapEvent {
  eventAction?: string;
  eventDate?: string;
}

interface RdapResponse {
  events?: RdapEvent[];
}

export async function fetchDomainAge(rawUrl: string): Promise<DomainAgeResult> {
  const { rootDomain, isRawIp } = extractRootDomain(rawUrl);

  if (!rootDomain) {
    return buildUnavailableResult('', 'No domain name to query.');
  }

  if (isRawIp) {
    return buildUnavailableResult(rootDomain, 'Raw IP addresses do not have RDAP domain registration records.');
  }

  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), RDAP_TIMEOUT_MS);

  try {
    const response = await fetch(`https://rdap.org/domain/${encodeURIComponent(rootDomain)}`, {
      method: 'GET',
      signal: controller.signal,
    });

    if (!response.ok) {
      return buildUnavailableResult(
        rootDomain,
        `RDAP registry returned HTTP ${response.status} (TLD may not support public RDAP).`
      );
    }

    const data = (await response.json()) as RdapResponse;
    const events = Array.isArray(data?.events) ? data.events : [];
    const regEvent = events.find(
      (ev) => typeof ev?.eventAction === 'string' && ev.eventAction.toLowerCase() === 'registration'
    );

    if (!regEvent?.eventDate) {
      return buildUnavailableResult(
        rootDomain,
        'RDAP record did not include a registration date event.'
      );
    }

    const regDate = new Date(regEvent.eventDate);
    if (Number.isNaN(regDate.getTime())) {
      return buildUnavailableResult(rootDomain, 'RDAP registration date could not be parsed.');
    }

    const now = new Date();
    const ageDays = Math.max(0, Math.floor((now.getTime() - regDate.getTime()) / (1000 * 60 * 60 * 24)));
    const registeredDate = regDate.toISOString().slice(0, 10);
    const formattedAge = formatDomainAge(ageDays, regDate, now);

    if (ageDays < 30) {
      return {
        domain: rootDomain,
        status: 'CRITICAL',
        badgeLabel: 'CRITICAL: NEW DOMAIN',
        ageDays,
        formattedAge,
        registeredDate,
        summaryForAi: `Domain Age: ${ageDays} day${ageDays === 1 ? '' : 's'} old (${formattedAge}), Registered on ${registeredDate}. CRITICAL: Brand New Domain (< 30 days old).`,
        sinhalaNote: `අවවාදයයි: මෙම වෙබ් අඩවිය සාදා ඇත්තේ දින ${ageDays}කට පෙරය. වංචනික සයිට් බොහොමයක් මෙලෙස අලුතින් සාදයි.`,
      };
    }

    if (ageDays <= 180) {
      return {
        domain: rootDomain,
        status: 'WARNING',
        badgeLabel: 'WARNING: RECENT',
        ageDays,
        formattedAge,
        registeredDate,
        summaryForAi: `Domain Age: ${ageDays} days old (${formattedAge}), Registered on ${registeredDate}. WARNING: Recently Registered Domain (30-180 days).`,
        sinhalaNote: `සැලකිලිමත් වන්න: මෙම වෙබ් අඩවිය ලියාපදිංචි කර ඇත්තේ මෑතකදීය (${formattedAge}). නිල වෙබ් ලිපිනය නිවැරදි දැයි පරීක්ෂා කරන්න.`,
      };
    }

    return {
      domain: rootDomain,
      status: 'TRUSTED',
      badgeLabel: 'TRUSTED: ESTABLISHED',
      ageDays,
      formattedAge,
      registeredDate,
      summaryForAi: `Domain Age: ${ageDays} days old (${formattedAge}), Registered on ${registeredDate}. TRUSTED: Established Domain (> 180 days).`,
      sinhalaNote: `මෙම වෙබ් අඩවිය දිගු කාලයක සිට පවතින වසමකි (${formattedAge}). කෙසේ වෙතත් සම්පූර්ණ වෙබ් ලිපිනය නිවැරදි දැයි සැමවිටම පරීක්ෂා කරන්න.`,
    };
  } catch (err) {
    const isTimeout = err instanceof Error && err.name === 'AbortError';
    return buildUnavailableResult(
      rootDomain,
      isTimeout
        ? 'RDAP lookup timed out after 5 seconds.'
        : 'RDAP registry could not be reached from this network.'
    );
  } finally {
    clearTimeout(timeoutId);
  }
}
