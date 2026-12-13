import React, { useMemo, useState } from 'react';
import {
  Clock,
  Search,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  TriangleAlert,
  X,
} from 'lucide-react';
import type { ScanRecord, VerdictLevel } from '../types/scanner';

interface HistoryDrawerProps {
  isOpen: boolean;
  history: ScanRecord[];
  onClose: () => void;
  onSelectRecord: (record: ScanRecord) => void;
  onDeleteRecord: (id: string) => void;
  onClearAll: () => void;
}

type FilterOption = 'ALL' | VerdictLevel;

export function HistoryDrawer({
  isOpen,
  history,
  onClose,
  onSelectRecord,
  onDeleteRecord,
  onClearAll,
}: HistoryDrawerProps) {
  const [searchQuery, setSearchQuery] = useState('');
  const [verdictFilter, setVerdictFilter] = useState<FilterOption>('ALL');

  const filteredHistory = useMemo(() => {
    return history.filter((item) => {
      const matchesFilter =
        verdictFilter === 'ALL' || item.layer2.verdict === verdictFilter;
      const q = searchQuery.trim().toLowerCase();
      const matchesSearch =
        !q ||
        item.url.toLowerCase().includes(q) ||
        item.layer1.defangedUrl.toLowerCase().includes(q) ||
        item.layer2.scamCategory.toLowerCase().includes(q);
      return matchesFilter && matchesSearch;
    });
  }, [history, searchQuery, verdictFilter]);

  if (!isOpen) return null;

  const getStatusMeta = (verdict: VerdictLevel) => {
    if (verdict === 'SAFE') {
      return { cls: 'text-emerald-400', Icon: ShieldCheck };
    }
    if (verdict === 'SUSPICIOUS') {
      return { cls: 'text-amber-400', Icon: TriangleAlert };
    }
    return { cls: 'text-red-400', Icon: ShieldAlert };
  };

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end bg-black/80 backdrop-blur-sm"
      role="dialog"
      aria-modal="true"
      aria-labelledby="history-drawer-title"
    >
      <div className="flex h-full w-full max-w-md flex-col border-l border-emerald-500/25 bg-[#0d0d0d] shadow-2xl">
        {/* Drawer Header */}
        <div className="flex items-center justify-between gap-4 border-b border-emerald-500/20 px-6 py-4">
          <div className="flex items-center gap-2.5">
            <Clock className="h-5 w-5 text-emerald-400" aria-hidden="true" />
            <h2 id="history-drawer-title" className="font-display text-lg font-semibold text-neutral-100">
              Recent Scan History
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg p-1.5 text-neutral-400 transition-colors hover:bg-neutral-800 hover:text-neutral-100"
            aria-label="Close scan history"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        {/* Search & Filter Toolbar */}
        <div className="space-y-3 border-b border-emerald-500/20 px-6 py-4">
          <div className="relative">
            <Search
              className="pointer-events-none absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-neutral-500"
              aria-hidden="true"
            />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Filter by domain or category..."
              className="w-full rounded-lg border border-emerald-500/25 bg-[#050505] py-2 pr-3 pl-9 text-xs text-neutral-100 placeholder:text-neutral-500 focus:border-emerald-400 focus:outline-none"
            />
          </div>

          <div className="flex flex-wrap items-center gap-1 rounded-lg border border-emerald-500/20 bg-[#050505] p-1">
            {(
              [
                { id: 'ALL', label: 'All' },
                { id: 'HIGH RISK / PHISHING', label: 'High Risk' },
                { id: 'SUSPICIOUS', label: 'Suspicious' },
                { id: 'SAFE', label: 'Safe' },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setVerdictFilter(tab.id)}
                className={`flex-1 rounded-md px-2.5 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                  verdictFilter === tab.id
                    ? 'bg-emerald-500/15 text-emerald-300'
                    : 'text-neutral-400 hover:text-neutral-200'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>
        </div>

        {/* History Items List */}
        <div className="flex-1 overflow-y-auto px-6 py-4">
          {history.length === 0 ? (
            <div className="flex h-full flex-col items-center justify-center py-12 text-center">
              <Clock className="h-8 w-8 text-neutral-600" aria-hidden="true" />
              <p className="mt-3 text-sm font-medium text-neutral-300">No scans recorded yet</p>
              <p className="mt-1 max-w-xs text-xs leading-relaxed text-neutral-500">
                Checked links and risk verdicts are stored privately in your browser so you can review them later.
              </p>
            </div>
          ) : filteredHistory.length === 0 ? (
            <div className="py-12 text-center text-sm text-neutral-400">
              No saved scans match your current filter.
            </div>
          ) : (
            <ul className="divide-y divide-emerald-500/15">
              {filteredHistory.map((item) => {
                const { cls, Icon } = getStatusMeta(item.layer2.verdict);
                return (
                  <li key={item.id} className="py-3.5 first:pt-0 last:pb-0">
                    <div className="flex items-start justify-between gap-2">
                      <button
                        type="button"
                        onClick={() => {
                          onSelectRecord(item);
                          onClose();
                        }}
                        className="group min-w-0 flex-1 text-left"
                      >
                        <div className="flex items-center gap-2">
                          <Icon className={`h-4 w-4 shrink-0 ${cls}`} aria-hidden="true" />
                          <span className={`text-xs font-semibold ${cls}`}>
                            {item.layer2.verdict}
                          </span>
                          <span className="text-neutral-600" aria-hidden="true">
                            ·
                          </span>
                          <span className="font-mono text-xs font-semibold tabular-nums text-neutral-300">
                            {item.layer2.riskScore}/100
                          </span>
                        </div>

                        <p className="mt-1.5 truncate font-mono text-xs text-neutral-200 group-hover:text-emerald-300 transition-colors">
                          {item.layer1.defangedUrl}
                        </p>

                        <p className="mt-1 text-xs text-neutral-400">
                          {item.layer2.scamCategory} ·{' '}
                          <span className="tabular-nums">
                            {new Date(item.timestamp).toLocaleString([], {
                              month: 'short',
                              day: 'numeric',
                              hour: '2-digit',
                              minute: '2-digit',
                            })}
                          </span>
                        </p>
                      </button>

                      <button
                        type="button"
                        onClick={() => onDeleteRecord(item.id)}
                        className="rounded-md p-1.5 text-neutral-500 transition-colors hover:bg-neutral-800 hover:text-red-400"
                        aria-label="Delete scan from history"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </li>
                );
              })}
            </ul>
          )}
        </div>

        {/* Drawer Footer */}
        {history.length > 0 && (
          <div className="flex items-center justify-between border-t border-emerald-500/20 px-6 py-3.5">
            <span className="text-xs text-neutral-400 tabular-nums">
              {history.length} saved scan{history.length === 1 ? '' : 's'}
            </span>
            <button
              type="button"
              onClick={onClearAll}
              className="text-xs font-medium text-red-400 transition-colors hover:text-red-300"
            >
              Clear All History
            </button>
          </div>
        )}
      </div>
    </div>
  );
}
