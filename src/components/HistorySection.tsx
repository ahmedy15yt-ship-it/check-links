import { useMemo, useState } from 'react';
import {
  Search,
  RotateCw,
  Trash2,
  Eye,
  ShieldCheck,
  ShieldAlert,
  ShieldX,
  Clock,
  Lock,
  Unlock,
} from 'lucide-react';
import type { HistoryEntry, ScanResult, VerdictLevel } from '../types/scan';

interface HistorySectionProps {
  entries: HistoryEntry[];
  onViewReport: (result: ScanResult) => void;
  onRescan: (url: string) => void;
  onDelete: (id: string) => void;
  onClearAll: () => void;
  onStartNewScan: () => void;
  isScanning: boolean;
}

type FilterVerdict = 'all' | VerdictLevel;

function formatScanDate(iso: string): string {
  try {
    return new Intl.DateTimeFormat('ar', {
      year: 'numeric',
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    }).format(new Date(iso));
  } catch {
    return iso;
  }
}

export function HistorySection({
  entries,
  onViewReport,
  onRescan,
  onDelete,
  onClearAll,
  onStartNewScan,
  isScanning,
}: HistorySectionProps) {
  const [query, setQuery] = useState('');
  const [filter, setFilter] = useState<FilterVerdict>('all');
  const [confirmClear, setConfirmClear] = useState(false);

  const counts = useMemo(() => {
    const safe = entries.filter((e) => e.result.verdict === 'safe').length;
    const warning = entries.filter((e) => e.result.verdict === 'warning').length;
    const danger = entries.filter((e) => e.result.verdict === 'danger').length;
    return { all: entries.length, safe, warning, danger };
  }, [entries]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return entries.filter((e) => {
      if (filter !== 'all' && e.result.verdict !== filter) return false;
      if (!q) return true;
      return (
        e.result.normalizedUrl.toLowerCase().includes(q) ||
        e.result.hostname.toLowerCase().includes(q) ||
        (e.result.metadata.title || '').toLowerCase().includes(q)
      );
    });
  }, [entries, filter, query]);

  return (
    <section
      className="animate-fade-up mx-auto w-full max-w-6xl px-4 py-12 sm:px-6 lg:px-8 space-y-6 overflow-x-clip"
      aria-label="سجل الروابط المفحوصة"
    >
      <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between border-b border-[#1E2B26] pb-6">
        <div>
          <h1 className="font-display text-2xl sm:text-3xl font-bold text-[#F0F5F2]">
            سجل الروابط المفحوصة
          </h1>
          <p className="mt-1.5 text-sm text-[#9CB0A6]">
            تُحفظ نتائج الفحص محلياً على جهازك مع حالة الأمان وتاريخ الفحص لإعادة التحقق أو الحذف في أي وقت.
          </p>
        </div>

        {entries.length > 0 && (
          <div className="shrink-0">
            {!confirmClear ? (
              <button
                type="button"
                onClick={() => setConfirmClear(true)}
                className="flex items-center gap-2 rounded-lg border border-[#2C4038] bg-[#0D1311] px-4 py-2 text-xs sm:text-sm font-medium text-[#9CB0A6] transition-colors hover:border-[#521B1B] hover:text-[#FCA5A5] whitespace-nowrap focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#10B981]"
              >
                <Trash2 className="h-4 w-4" aria-hidden="true" />
                <span>مسح السجل بالكامل</span>
              </button>
            ) : (
              <div className="flex items-center gap-2">
                <span className="text-xs text-[#FCA5A5]">تأكيد المسح؟</span>
                <button
                  type="button"
                  onClick={() => {
                    onClearAll();
                    setConfirmClear(false);
                  }}
                  className="rounded-lg bg-[#DC2626] px-3 py-1.5 text-xs font-semibold text-white hover:bg-[#EF4444] whitespace-nowrap"
                >
                  نعم، امسح
                </button>
                <button
                  type="button"
                  onClick={() => setConfirmClear(false)}
                  className="rounded-lg border border-[#2C4038] bg-[#0D1311] px-3 py-1.5 text-xs text-[#F0F5F2] hover:bg-[#16201C] whitespace-nowrap"
                >
                  إلغاء
                </button>
              </div>
            )}
          </div>
        )}
      </div>

      {/* Summary metrics row */}
      <div className="grid grid-cols-2 gap-px overflow-hidden rounded-2xl border border-[#1E2B26] bg-[#1E2B26] sm:grid-cols-4">
        <div className="bg-[#0D1311] p-5">
          <p className="text-xs text-[#9CB0A6]">إجمالي الفحوصات</p>
          <p className="mt-1.5 font-mono text-2xl font-semibold text-[#F0F5F2] tabular-nums">{counts.all}</p>
        </div>
        <div className="bg-[#0D1311] p-5">
          <p className="text-xs text-[#9CB0A6]">روابط آمنة</p>
          <p className="mt-1.5 font-mono text-2xl font-semibold text-[#34D399] tabular-nums">{counts.safe}</p>
        </div>
        <div className="bg-[#0D1311] p-5">
          <p className="text-xs text-[#9CB0A6]">روابط تحذير</p>
          <p className="mt-1.5 font-mono text-2xl font-semibold text-[#FBBF24] tabular-nums">{counts.warning}</p>
        </div>
        <div className="bg-[#0D1311] p-5">
          <p className="text-xs text-[#9CB0A6]">روابط خطيرة</p>
          <p className="mt-1.5 font-mono text-2xl font-semibold text-[#F87171] tabular-nums">{counts.danger}</p>
        </div>
      </div>

      {entries.length === 0 ? (
        <div className="flex flex-col items-center justify-center rounded-2xl border border-[#1E2B26] bg-[#0D1311] px-6 py-20 text-center">
          <div className="mb-4 flex h-14 w-14 items-center justify-center rounded-2xl border border-[#134E3A] bg-[#0A1F18] text-[#10B981]">
            <Clock className="h-6 w-6" aria-hidden="true" />
          </div>
          <h2 className="font-display text-lg font-semibold text-[#F0F5F2]">
            لا توجد روابط في السجل بعد
          </h2>
          <p className="mt-2 max-w-md text-sm text-[#9CB0A6]">
            سيظهر كل رابط تقوم بفحصه هنا تلقائياً مع نتيجته الأمنية وحالة شهادة SSL وتاريخ الفحص.
          </p>
          <button
            type="button"
            onClick={onStartNewScan}
            className="mt-6 rounded-xl bg-[#10B981] px-6 py-2.5 text-sm font-semibold text-[#04120D] transition-colors hover:bg-[#34D399] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#A7F3D0]"
          >
            افحص أول رابط الآن
          </button>
        </div>
      ) : (
        <div className="space-y-4">
          {/* Search & Filter Toolbar */}
          <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <div className="relative flex-1 max-w-md">
              <Search
                className="pointer-events-none absolute right-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-[#6F857B]"
                aria-hidden="true"
              />
              <label htmlFor="history-search" className="sr-only">
                البحث في سجل الروابط
              </label>
              <input
                id="history-search"
                type="search"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="ابحث باسم النطاق أو الرابط..."
                className="h-10 w-full rounded-xl border border-[#1E2B26] bg-[#0D1311] pr-10 pl-4 text-sm text-[#F0F5F2] placeholder:text-[#5B7066] focus:border-[#10B981] focus:outline-none"
              />
            </div>

            <div className="flex items-center gap-1 rounded-xl border border-[#1E2B26] bg-[#0D1311] p-1 overflow-x-auto">
              {(
                [
                  { id: 'all', label: `الكل (${counts.all})` },
                  { id: 'safe', label: `آمن (${counts.safe})` },
                  { id: 'warning', label: `تحذير (${counts.warning})` },
                  { id: 'danger', label: `خطر (${counts.danger})` },
                ] as Array<{ id: FilterVerdict; label: string }>
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setFilter(tab.id)}
                  className={`whitespace-nowrap shrink-0 rounded-lg px-3.5 py-1.5 text-xs font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#10B981] ${
                    filter === tab.id
                      ? 'bg-[#121A17] text-[#34D399]'
                      : 'text-[#9CB0A6] hover:text-[#F0F5F2]'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>
          </div>

          {/* History Table */}
          {filtered.length === 0 ? (
            <div className="rounded-2xl border border-[#1E2B26] bg-[#0D1311] p-10 text-center text-sm text-[#9CB0A6]">
              لا توجد نتائج مطابقة لعامل البحث أو التصفية المحدد.
            </div>
          ) : (
            <div className="overflow-hidden rounded-2xl border border-[#1E2B26] bg-[#0D1311]">
              <div className="overflow-x-auto">
                <table className="w-full min-w-[780px] border-collapse text-right text-sm">
                  <thead>
                    <tr className="border-b border-[#1E2B26] bg-[#0A0F0D] text-xs font-medium text-[#6F857B]">
                      <th className="py-3.5 pr-5 pl-3 font-medium">الرابط والموقع</th>
                      <th className="py-3.5 px-3 font-medium">الحالة</th>
                      <th className="py-3.5 px-3 font-medium">الدرجة</th>
                      <th className="py-3.5 px-3 font-medium">SSL / الخبيثات</th>
                      <th className="py-3.5 px-3 font-medium">تاريخ الفحص</th>
                      <th className="py-3.5 pl-5 pr-3 font-medium text-left">الإجراءات</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1E2B26]">
                    {filtered.map(({ id, result }) => {
                      const statusMeta =
                        result.verdict === 'safe'
                          ? { Icon: ShieldCheck, color: 'text-[#34D399]', label: 'آمن' }
                          : result.verdict === 'warning'
                            ? { Icon: ShieldAlert, color: 'text-[#FBBF24]', label: 'تحذير' }
                            : { Icon: ShieldX, color: 'text-[#F87171]', label: 'خطر' };
                      const StatusIcon = statusMeta.Icon;

                      return (
                        <tr key={id} className="transition-colors hover:bg-[#121A17]/60">
                          <td className="py-4 pr-5 pl-3 max-w-[280px] text-right">
                            <button
                              type="button"
                              onClick={() => onViewReport(result)}
                              className="block w-full text-right group focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#10B981] rounded"
                            >
                              <p dir="auto" className="text-right font-medium text-[#F0F5F2] truncate group-hover:text-[#34D399] transition-colors">
                                {result.metadata.title || result.hostname}
                              </p>
                              <p dir="ltr" className="mt-0.5 text-right font-mono text-xs text-[#6F857B] truncate">
                                {result.normalizedUrl}
                              </p>
                            </button>
                          </td>
                          <td className="py-4 px-3 whitespace-nowrap">
                            <span className={`inline-flex items-center gap-1.5 text-xs font-semibold ${statusMeta.color}`}>
                              <StatusIcon className="h-4 w-4" aria-hidden="true" />
                              {statusMeta.label}
                            </span>
                          </td>
                          <td className="py-4 px-3 whitespace-nowrap font-mono text-sm font-semibold tabular-nums text-[#F0F5F2]" dir="ltr">
                            {result.score}/100
                          </td>
                          <td className="py-4 px-3 whitespace-nowrap text-xs text-[#9CB0A6]">
                            <span className="inline-flex items-center gap-1">
                              {result.ssl.valid && result.protocol === 'HTTPS' ? (
                                <Lock className="h-3.5 w-3.5 text-[#10B981]" aria-hidden="true" />
                              ) : (
                                <Unlock className="h-3.5 w-3.5 text-[#F59E0B]" aria-hidden="true" />
                              )}
                              {result.ssl.valid && result.protocol === 'HTTPS' ? 'موثوقة' : 'تنبيه'}
                            </span>
                            <span className="mx-1.5 text-[#2C4038]" aria-hidden="true">·</span>
                            <span className="tabular-nums">
                              خبيث: {result.malware.riskPercent}%
                            </span>
                          </td>
                          <td className="py-4 px-3 whitespace-nowrap text-xs text-[#9CB0A6] tabular-nums">
                            {formatScanDate(result.scannedAt)}
                          </td>
                          <td className="py-4 pl-5 pr-3 whitespace-nowrap">
                            <div className="flex items-center justify-end gap-1.5">
                              <button
                                type="button"
                                onClick={() => onViewReport(result)}
                                className="flex h-8 w-8 items-center justify-center rounded-lg border border-[#1E2B26] bg-[#0B100E] text-[#9CB0A6] transition-colors hover:border-[#2C4038] hover:text-[#F0F5F2] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#10B981]"
                                aria-label={`عرض تقرير ${result.hostname}`}
                                title="عرض التقرير"
                              >
                                <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                              </button>
                              <button
                                type="button"
                                disabled={isScanning}
                                onClick={() => onRescan(result.inputUrl)}
                                className="flex h-8 w-8 items-center justify-center rounded-lg border border-[#1E2B26] bg-[#0B100E] text-[#9CB0A6] transition-colors hover:border-[#10B981]/60 hover:text-[#34D399] disabled:opacity-40 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#10B981]"
                                aria-label={`إعادة فحص ${result.hostname}`}
                                title="إعادة فحص"
                              >
                                <RotateCw className="h-3.5 w-3.5" aria-hidden="true" />
                              </button>
                              <button
                                type="button"
                                onClick={() => onDelete(id)}
                                className="flex h-8 w-8 items-center justify-center rounded-lg border border-[#1E2B26] bg-[#0B100E] text-[#9CB0A6] transition-colors hover:border-[#521B1B] hover:text-[#F87171] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#EF4444]"
                                aria-label={`حذف ${result.hostname} من السجل`}
                                title="حذف من السجل"
                              >
                                <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                              </button>
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
