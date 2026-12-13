import type { ScanRecord } from '../types/scanner';

const STORAGE_KEY = 'safelink_ai_scan_history_v1';
const MAX_HISTORY_ITEMS = 25;

export function loadScanHistory(): ScanRecord[] {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

export function saveScanRecord(record: ScanRecord): ScanRecord[] {
  const existing = loadScanHistory();
  const deduped = existing.filter(
    (item) => !(item.url === record.url && item.message === record.message)
  );
  const updated = [record, ...deduped].slice(0, MAX_HISTORY_ITEMS);
  try {
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(updated));
  } catch {
    // Ignore storage quota errors gracefully
  }
  return updated;
}

export function deleteScanRecord(id: string): ScanRecord[] {
  const updated = loadScanHistory().filter((item) => item.id !== id);
  try {
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(updated));
  } catch {
    // Ignore storage errors
  }
  return updated;
}

export function clearScanHistory(): ScanRecord[] {
  try {
    window.localStorage.removeItem(STORAGE_KEY);
  } catch {
    // Ignore storage errors
  }
  return [];
}
