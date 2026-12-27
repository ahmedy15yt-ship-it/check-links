import type { HistoryEntry, ScanResult } from '../types/scan';

const STORAGE_KEY = 'mirsad_scan_history_v1';
const MAX_HISTORY_ITEMS = 50;

export function loadScanHistory(): HistoryEntry[] {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter(
      (item): item is HistoryEntry =>
        Boolean(item && typeof item.id === 'string' && item.result && typeof item.result.normalizedUrl === 'string')
    );
  } catch {
    return [];
  }
}

export function saveScanHistory(entries: HistoryEntry[]): void {
  try {
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(entries.slice(0, MAX_HISTORY_ITEMS)));
  } catch {
    // Ignore storage quota errors gracefully
  }
}

export function upsertHistoryEntry(entries: HistoryEntry[], result: ScanResult): HistoryEntry[] {
  const next: HistoryEntry[] = [
    { id: result.id, result },
    ...entries.filter((e) => e.result.normalizedUrl !== result.normalizedUrl),
  ].slice(0, MAX_HISTORY_ITEMS);
  saveScanHistory(next);
  return next;
}

export function removeHistoryEntry(entries: HistoryEntry[], id: string): HistoryEntry[] {
  const next = entries.filter((e) => e.id !== id);
  saveScanHistory(next);
  return next;
}

export function clearScanHistory(): HistoryEntry[] {
  try {
    window.localStorage.removeItem(STORAGE_KEY);
  } catch {
    // ignore
  }
  return [];
}
