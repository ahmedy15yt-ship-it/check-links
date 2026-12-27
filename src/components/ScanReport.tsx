import { useState } from 'react';
import {
  ShieldCheck,
  ShieldAlert,
  ShieldX,
  RotateCw,
  Copy,
  Check,
  ExternalLink,
  Lock,
  Unlock,
  Globe,
  Server,
  Bug,
  CheckCircle2,
  AlertTriangle,
  XCircle,
  Info,
  ArrowLeft,
} from 'lucide-react';
import type { ScanResult } from '../types/scan';
import { ScoreGauge } from './ScoreGauge';
import { sanitizeExternalUrl } from '../utils/urlAnalysis';

interface ScanReportProps {
  result: ScanResult;
  onRescan: (url: string) => void;
  isScanning: boolean;
}

type ReportTab = 'overview' | 'malware' | 'ssl' | 'headers' | 'domain';

function formatDateArabic(iso: string | null): string {
  if (!iso) return 'غير متوفر';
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

function formatDateOnly(iso: string | null): string {
  if (!iso) return 'غير متوفر';
  try {
    return new Intl.DateTimeFormat('ar', {
      year: 'numeric',
      month: 'long',
      day: 'numeric',
    }).format(new Date(iso));
  } catch {
    return iso;
  }
}

function formatBytes(bytes: number | null): string {
  if (!bytes || bytes <= 0) return 'غير محدد';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function ScanReport({ result, onRescan, isScanning }: ScanReportProps) {
  const [activeTab, setActiveTab] = useState<ReportTab>('overview');
  const [copied, setCopied] = useState(false);
  const [faviconError, setFaviconError] = useState(false);
  const [ogError, setOgError] = useState(false);
  const [confirmOpenRisky, setConfirmOpenRisky] = useState(false);

  const safeHref = sanitizeExternalUrl(result.finalUrl) || sanitizeExternalUrl(result.normalizedUrl);
  const safeFavicon = !faviconError ? sanitizeExternalUrl(result.metadata.faviconUrl) : null;
  const safeOgImage = !ogError ? sanitizeExternalUrl(result.metadata.ogImageUrl) : null;

  const verdictTheme =
    result.verdict === 'safe'
      ? {
          surface: 'border-[#134E3A] bg-[#0A1F18]/70',
          iconWrap: 'bg-[#10B981]/15 text-[#34D399] border-[#10B981]/30',
          titleText: 'text-[#6EE7B7]',
          Icon: ShieldCheck,
        }
      : result.verdict === 'warning'
        ? {
            surface: 'border-[#4B370E] bg-[#1A1408]/80',
            iconWrap: 'bg-[#F59E0B]/15 text-[#FBBF24] border-[#F59E0B]/30',
            titleText: 'text-[#FDE68A]',
            Icon: ShieldAlert,
          }
        : {
            surface: 'border-[#521B1B] bg-[#1C0B0B]/85',
            iconWrap: 'bg-[#EF4444]/15 text-[#F87171] border-[#EF4444]/30',
            titleText: 'text-[#FCA5A5]',
            Icon: ShieldX,
          };

  const VerdictIcon = verdictTheme.Icon;

  const handleCopyReport = async () => {
    const summaryLines = [
      `تقرير مِرصاد لفحص الروابط`,
      `الرابط: ${result.normalizedUrl}`,
      `الحالة: ${result.verdictLabel}`,
      `درجة الأمان: ${result.score}/100 (${result.grade})`,
      `فحص البرمجيات الخبيثة: ${result.malware.statusLabel} (${result.malware.riskPercent}%)`,
      `شهادة SSL: ${result.ssl.available ? (result.ssl.valid ? 'صالحة وموثوقة' : 'غير موثوقة') : result.protocol === 'HTTPS' ? 'غير متوفرة' : 'غير مشفّر (HTTP)'}`,
      `تقسيم المخاطر:`,
      ...result.riskBreakdown.map((r) => `- ${r.label}: ${r.riskPercent}%`),
      `تاريخ الفحص: ${formatDateArabic(result.scannedAt)}`,
    ];
    try {
      await navigator.clipboard.writeText(summaryLines.join('\n'));
      setCopied(true);
      setTimeout(() => setCopied(false), 2200);
    } catch {
      // ignore clipboard restrictions
    }
  };

  const sslSummaryText = result.protocol !== 'HTTPS'
    ? 'غير مشفّر'
    : result.ssl.available
      ? result.ssl.valid
        ? 'صالحة وموثوقة'
        : 'غير موثوقة'
      : 'غير متاحة';

  const sslDetailText = result.protocol !== 'HTTPS'
    ? 'بروتوكول HTTP'
    : result.ssl.daysRemaining !== null
      ? `متبقٍ ${result.ssl.daysRemaining} يوماً`
      : result.ssl.issuer || '—';

  const domainAgeText = result.domain.available && result.domain.ageDays !== null
    ? result.domain.ageDays >= 365
      ? `${Math.floor(result.domain.ageDays / 365)} سنوات`
      : `${result.domain.ageDays} يوماً`
    : result.dns.resolved
      ? 'DNS نشط'
      : 'غير متوفر';

  const malwareShort =
    result.malware.status === 'clean'
      ? 'سليم'
      : result.malware.status === 'suspicious'
        ? 'اشتباه'
        : 'خطر';

  const tabs: Array<{ id: ReportTab; label: string }> = [
    { id: 'overview', label: `ملخص المؤشرات (${result.findings.length})` },
    { id: 'malware', label: 'فحص البرمجيات الخبيثة' },
    { id: 'ssl', label: 'شهادة SSL والشبكة' },
    { id: 'headers', label: 'ترويسات الحماية' },
    { id: 'domain', label: 'النطاق والتوجيهات' },
  ];

  const dangerCount = result.findings.filter((f) => f.severity === 'danger').length;
  const warningCount = result.findings.filter((f) => f.severity === 'warning').length;

  return (
    <section
      className="animate-fade-up mx-auto max-w-6xl px-4 py-10 sm:px-6 lg:px-8 space-y-6"
      aria-label="تقرير فحص الرابط"
    >
      {/* 1. Primary Verdict Card */}
      <div className={`rounded-2xl border p-6 sm:p-8 ${verdictTheme.surface}`}>
        <div className="flex flex-col gap-6 lg:flex-row lg:items-center lg:justify-between">
          <div className="flex flex-col gap-6 sm:flex-row sm:items-center">
            <ScoreGauge score={result.score} grade={result.grade} verdict={result.verdict} />
            <div className="min-w-0 space-y-2.5 text-right">
              <div className="flex items-center gap-2.5">
                <span className={`flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border ${verdictTheme.iconWrap}`}>
                  <VerdictIcon className="h-4.5 w-4.5" aria-hidden="true" />
                </span>
                <h2 className={`font-display text-2xl sm:text-3xl font-bold ${verdictTheme.titleText}`}>
                  {result.verdictLabel}
                </h2>
              </div>
              <p className="max-w-2xl text-sm sm:text-base leading-relaxed text-[#D8E3DD]">
                {result.verdictSummary}
              </p>
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1 pt-1 text-xs text-[#9CB0A6]">
                <span dir="ltr" className="font-mono text-[#E2ECE6] break-all">
                  {result.normalizedUrl}
                </span>
                <span aria-hidden="true">·</span>
                <span className="tabular-nums">{formatDateArabic(result.scannedAt)}</span>
                <span aria-hidden="true">·</span>
                <span className="tabular-nums">زمن الفحص {(result.durationMs / 1000).toFixed(2)} ث</span>
              </div>
              {(dangerCount > 0 || warningCount > 0) && (
                <p className="text-xs text-[#9CB0A6] tabular-nums">
                  {dangerCount > 0 && `مؤشرات حرجة: ${dangerCount}`}
                  {dangerCount > 0 && warningCount > 0 && ' · '}
                  {warningCount > 0 && `تحذيرات: ${warningCount}`}
                </p>
              )}
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2.5 lg:flex-col lg:items-stretch shrink-0">
            <button
              type="button"
              onClick={() => onRescan(result.inputUrl)}
              disabled={isScanning}
              className="flex items-center justify-center gap-2 rounded-lg border border-[#2C4038] bg-[#0D1311] px-4 py-2.5 text-sm font-medium text-[#F0F5F2] transition-colors hover:border-[#10B981] hover:text-[#34D399] disabled:opacity-50 whitespace-nowrap focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#10B981]"
            >
              <RotateCw className={`h-4 w-4 ${isScanning ? 'animate-spin' : ''}`} aria-hidden="true" />
              <span>إعادة الفحص</span>
            </button>

            <button
              type="button"
              onClick={handleCopyReport}
              className="flex items-center justify-center gap-2 rounded-lg border border-[#1E2B26] bg-[#121A17] px-4 py-2.5 text-sm font-medium text-[#9CB0A6] transition-colors hover:border-[#2C4038] hover:text-[#F0F5F2] whitespace-nowrap focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#10B981]"
            >
              {copied ? (
                <>
                  <Check className="h-4 w-4 text-[#34D399]" aria-hidden="true" />
                  <span className="text-[#34D399]">تم نسخ التقرير</span>
                </>
              ) : (
                <>
                  <Copy className="h-4 w-4" aria-hidden="true" />
                  <span>نسخ التقرير</span>
                </>
              )}
            </button>

            {safeHref && result.verdict === 'safe' && !result.blockedForSafety && (
              <a
                href={safeHref}
                target="_blank"
                rel="noopener noreferrer"
                className="flex items-center justify-center gap-2 rounded-lg bg-[#10B981] px-4 py-2.5 text-sm font-semibold text-[#04120D] transition-colors hover:bg-[#34D399] whitespace-nowrap focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#A7F3D0]"
              >
                <span>فتح الموقع</span>
                <ExternalLink className="h-4 w-4" aria-hidden="true" />
              </a>
            )}

            {safeHref && result.verdict !== 'safe' && !result.blockedForSafety && (
              <button
                type="button"
                onClick={() => setConfirmOpenRisky((v) => !v)}
                className="flex items-center justify-center gap-2 rounded-lg border border-[#521B1B] bg-[#1C0B0B] px-4 py-2.5 text-xs font-medium text-[#FCA5A5] transition-colors hover:bg-[#2A1010] whitespace-nowrap focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#EF4444]"
              >
                <span>خيارات الفتح</span>
                <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
            )}
          </div>
        </div>

        {confirmOpenRisky && safeHref && (
          <div className="mt-5 flex flex-col gap-3 rounded-xl border border-[#521B1B] bg-[#120707] p-4 sm:flex-row sm:items-center sm:justify-between">
            <p className="text-xs sm:text-sm text-[#FCA5A5]">
              تنبيه: يحمل هذا الرابط مؤشرات خطر أو تحذير. المتابعة على مسؤوليتك الشخصية.
            </p>
            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={() => setConfirmOpenRisky(false)}
                className="rounded-lg border border-[#2C4038] bg-[#0D1311] px-3.5 py-2 text-xs font-medium text-[#F0F5F2] hover:bg-[#16201C] whitespace-nowrap"
              >
                إلغاء
              </button>
              <a
                href={safeHref}
                target="_blank"
                rel="noopener noreferrer"
                className="rounded-lg bg-[#DC2626] px-3.5 py-2 text-xs font-semibold text-white hover:bg-[#EF4444] whitespace-nowrap"
              >
                المتابعة رغم الخطر
              </a>
            </div>
          </div>
        )}

        {result.reachabilityNote && (
          <div className="mt-5 flex items-start gap-2.5 rounded-xl border border-[#2C4038] bg-[#0B100E] px-4 py-3 text-xs sm:text-sm text-[#9CB0A6]">
            <Info className="mt-0.5 h-4 w-4 shrink-0 text-[#34D399]" aria-hidden="true" />
            <span>{result.reachabilityNote}</span>
          </div>
        )}
      </div>

      {/* 2. 4-Column Key Metrics Strip */}
      <div className="grid grid-cols-2 overflow-hidden rounded-2xl border border-[#1E2B26] bg-[#1E2B26] gap-px lg:grid-cols-4">
        <div className="bg-[#0D1311] p-5">
          <div className="flex items-center justify-between text-xs text-[#9CB0A6]">
            <span>حالة شهادة SSL</span>
            {result.ssl.valid && result.protocol === 'HTTPS' ? (
              <Lock className="h-4 w-4 text-[#10B981]" aria-hidden="true" />
            ) : (
              <Unlock className="h-4 w-4 text-[#F59E0B]" aria-hidden="true" />
            )}
          </div>
          <p className={`mt-2 font-display text-lg font-semibold ${
            result.ssl.valid && result.protocol === 'HTTPS'
              ? 'text-[#34D399]'
              : result.protocol !== 'HTTPS'
                ? 'text-[#F87171]'
                : 'text-[#FBBF24]'
          }`}>
            {sslSummaryText}
          </p>
          <p className="mt-1 text-xs text-[#6F857B] truncate tabular-nums">{sslDetailText}</p>
        </div>

        <div className="bg-[#0D1311] p-5">
          <div className="flex items-center justify-between text-xs text-[#9CB0A6]">
            <span>البرمجيات الخبيثة</span>
            <Bug
              className={`h-4 w-4 ${
                result.malware.status === 'clean'
                  ? 'text-[#10B981]'
                  : result.malware.status === 'suspicious'
                    ? 'text-[#F59E0B]'
                    : 'text-[#EF4444]'
              }`}
              aria-hidden="true"
            />
          </div>
          <p className={`mt-2 font-display text-lg font-semibold ${
            result.malware.status === 'clean'
              ? 'text-[#34D399]'
              : result.malware.status === 'suspicious'
                ? 'text-[#FBBF24]'
                : 'text-[#F87171]'
          }`}>
            {malwareShort}
          </p>
          <p className="mt-1 text-xs text-[#6F857B] tabular-nums">
            نسبة الخطر: {result.malware.riskPercent}%
          </p>
        </div>

        <div className="bg-[#0D1311] p-5">
          <div className="flex items-center justify-between text-xs text-[#9CB0A6]">
            <span>حالة الاستجابة</span>
            <Server className="h-4 w-4 text-[#6F857B]" aria-hidden="true" />
          </div>
          <p className="mt-2 font-mono text-lg font-semibold text-[#F0F5F2] tabular-nums" dir="ltr">
            {result.metadata.statusCode ? `HTTP ${result.metadata.statusCode}` : '—'}
          </p>
          <p className="mt-1 text-xs text-[#6F857B] tabular-nums">
            {result.metadata.responseTimeMs !== null ? `السرعة: ${result.metadata.responseTimeMs} مللي ث` : 'غير متصل'}
          </p>
        </div>

        <div className="bg-[#0D1311] p-5">
          <div className="flex items-center justify-between text-xs text-[#9CB0A6]">
            <span>عمر النطاق</span>
            <Globe className="h-4 w-4 text-[#6F857B]" aria-hidden="true" />
          </div>
          <p className="mt-2 font-display text-lg font-semibold text-[#F0F5F2] tabular-nums">
            {domainAgeText}
          </p>
          <p className="mt-1 text-xs text-[#6F857B] truncate" dir="ltr">
            {result.domain.domain || result.hostname}
          </p>
        </div>
      </div>

      {/* 3. Site Identity + Risk Breakdown Percentage Split */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12 items-stretch">
        {/* Risk Breakdown in Percentages (7 cols) */}
        <div className="rounded-2xl border border-[#1E2B26] bg-[#0D1311] p-6 lg:col-span-7 flex flex-col">
          <div className="mb-5 flex flex-wrap items-baseline justify-between gap-2 border-b border-[#1E2B26] pb-4">
            <div>
              <h3 className="font-display text-lg font-semibold text-[#F0F5F2]">
                تقسيم المخاطر إلى نسب مئوية
              </h3>
              <p className="mt-1 text-xs text-[#9CB0A6]">
                يوضّح سبب تصنيف الرابط عبر خمسة محاور فحص مستقلة (النسبة الأقل أفضل؛ غياب الترويسات الإضافية لا يعني خطراً مباشراً)
              </p>
            </div>
            <span className="font-mono text-xs text-[#6F857B] tabular-nums">
              0% آمن · 100% خطر مرتفع
            </span>
          </div>

          <div className="space-y-5 flex-1">
            {result.riskBreakdown.map((item) => {
              const color =
                item.status === 'safe'
                  ? { bar: 'bg-[#10B981]', text: 'text-[#34D399]', label: 'منخفض' }
                  : item.status === 'warning'
                    ? { bar: 'bg-[#F59E0B]', text: 'text-[#FBBF24]', label: 'متوسط' }
                    : { bar: 'bg-[#EF4444]', text: 'text-[#F87171]', label: 'مرتفع' };

              return (
                <div key={item.id} className="space-y-1.5">
                  <div className="flex items-center justify-between gap-3">
                    <span className="text-sm font-medium text-[#F0F5F2]">{item.label}</span>
                    <div className="flex items-center gap-2 shrink-0 text-xs">
                      <span className={`font-medium ${color.text}`}>{color.label}</span>
                      <span aria-hidden="true" className="text-[#2C4038]">·</span>
                      <span className={`font-mono font-semibold tabular-nums ${color.text}`} dir="ltr">
                        {item.riskPercent}%
                      </span>
                    </div>
                  </div>
                  <div className="h-2 w-full overflow-hidden rounded-full bg-[#16201C]">
                    <div
                      className={`h-full rounded-full ${color.bar}`}
                      style={{
                        width: `${Math.max(item.riskPercent, item.riskPercent === 0 ? 0 : 3)}%`,
                        transition: 'width 0.65s cubic-bezier(0.16, 1, 0.3, 1)',
                      }}
                    />
                  </div>
                  <p className="text-xs leading-relaxed text-[#6F857B]">{item.reason}</p>
                </div>
              );
            })}
          </div>
        </div>

        {/* Website Metadata Identity Card (5 cols) */}
        <div className="rounded-2xl border border-[#1E2B26] bg-[#0D1311] overflow-hidden lg:col-span-5 flex flex-col">
          <div className="relative h-40 w-full overflow-hidden border-b border-[#1E2B26] bg-[#0B100E]">
            {safeOgImage ? (
              <img
                src={safeOgImage}
                alt={`صورة معاينة ${result.metadata.title || result.hostname}`}
                referrerPolicy="no-referrer"
                onError={() => setOgError(true)}
                className="h-full w-full object-cover"
              />
            ) : (
              <div className="flex h-full w-full flex-col items-center justify-center bg-gradient-to-br from-[#0A1F18] via-[#0B100E] to-[#070A09] px-6 text-center">
                <Globe className="mb-2 h-8 w-8 text-[#10B981]/60" strokeWidth={1.5} aria-hidden="true" />
                <span dir="ltr" className="font-mono text-xs text-[#9CB0A6] truncate max-w-full">
                  {result.hostname}
                </span>
              </div>
            )}
            <div className="absolute inset-0 bg-gradient-to-t from-[#0D1311] via-transparent to-transparent" />
          </div>

          <div className="flex flex-1 flex-col p-6">
            <div className="flex items-start gap-3">
              <div className="flex h-10 w-10 shrink-0 items-center justify-center overflow-hidden rounded-lg border border-[#1E2B26] bg-[#121A17]">
                {safeFavicon ? (
                  <img
                    src={safeFavicon}
                    alt=""
                    referrerPolicy="no-referrer"
                    onError={() => setFaviconError(true)}
                    className="h-6 w-6 object-contain"
                  />
                ) : (
                  <Globe className="h-5 w-5 text-[#6F857B]" aria-hidden="true" />
                )}
              </div>
              <div className="min-w-0 flex-1">
                <h3 dir="auto" className="text-right font-display text-base font-semibold text-[#F0F5F2] line-clamp-2">
                  {result.metadata.title || result.hostname}
                </h3>
                <p dir="ltr" className="mt-0.5 text-right font-mono text-xs text-[#34D399] truncate">
                  {result.hostname}
                </p>
              </div>
            </div>

            <p className="mt-4 text-xs sm:text-sm leading-relaxed text-[#9CB0A6] line-clamp-3">
              {result.metadata.description ||
                'لم يُرجع الموقع وصفاً تعريفياً، أو تم تقييد جلب الصفحة لأسباب تتعلق بالأمان أو إعدادات الخادم.'}
            </p>

            <dl className="mt-auto pt-5 space-y-2.5 border-t border-[#1E2B26] text-xs">
              <div className="flex items-center justify-between gap-4">
                <dt className="text-[#6F857B]">عنوان IP الرئيسي</dt>
                <dd dir="ltr" className="font-mono text-[#F0F5F2] tabular-nums">
                  {result.dns.ipv4[0] || result.dns.ipv6[0] || 'غير متوفر'}
                </dd>
              </div>
              <div className="flex items-center justify-between gap-4">
                <dt className="text-[#6F857B]">الخادم</dt>
                <dd dir="ltr" className="font-mono text-[#F0F5F2] truncate max-w-[180px]">
                  {result.metadata.server || 'مخفي / غير معلن'}
                </dd>
              </div>
              <div className="flex items-center justify-between gap-4">
                <dt className="text-[#6F857B]">حجم الصفحة / اللغة</dt>
                <dd dir="ltr" className="font-mono text-[#F0F5F2] tabular-nums">
                  {formatBytes(result.metadata.contentLengthBytes)}
                  {result.metadata.language ? ` · ${result.metadata.language}` : ''}
                </dd>
              </div>
              <div className="flex items-center justify-between gap-4">
                <dt className="text-[#6F857B]">التوجيهات المرصودة</dt>
                <dd className="font-mono text-[#F0F5F2] tabular-nums">
                  {result.redirects.length > 0 ? `${result.redirects.length} محطات` : 'مباشر'}
                </dd>
              </div>
            </dl>
          </div>
        </div>
      </div>

      {/* 4. Detailed Tabbed Technical Analysis */}
      <div className="rounded-2xl border border-[#1E2B26] bg-[#0D1311] overflow-hidden">
        <div
          className="flex items-center gap-1 overflow-x-auto border-b border-[#1E2B26] bg-[#0A0F0D] px-3 py-2"
          role="tablist"
          aria-label="أقسام التقرير الفني"
        >
          {tabs.map((tab) => (
            <button
              key={tab.id}
              type="button"
              role="tab"
              aria-selected={activeTab === tab.id}
              onClick={() => setActiveTab(tab.id)}
              className={`whitespace-nowrap shrink-0 rounded-lg px-4 py-2 text-xs sm:text-sm font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#10B981] ${
                activeTab === tab.id
                  ? 'bg-[#121A17] text-[#34D399]'
                  : 'text-[#9CB0A6] hover:text-[#F0F5F2]'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <div className="p-6 sm:p-8" role="tabpanel">
          {activeTab === 'overview' && (
            <div className="space-y-4">
              {result.findings.map((finding) => {
                const meta =
                  finding.severity === 'danger'
                    ? { Icon: XCircle, color: 'text-[#F87171]', label: 'خطر', border: 'border-[#521B1B] bg-[#160A0A]' }
                    : finding.severity === 'warning'
                      ? { Icon: AlertTriangle, color: 'text-[#FBBF24]', label: 'تحذير', border: 'border-[#4B370E] bg-[#141007]' }
                      : finding.severity === 'info'
                        ? { Icon: Info, color: 'text-[#9CB0A6]', label: 'ملاحظة', border: 'border-[#1E2B26] bg-[#0B100E]' }
                        : { Icon: CheckCircle2, color: 'text-[#34D399]', label: 'سليم', border: 'border-[#134E3A]/60 bg-[#091611]' };
                const Icon = meta.Icon;

                return (
                  <div key={finding.id} className={`rounded-xl border p-4 ${meta.border}`}>
                    <div className="flex items-start gap-3">
                      <Icon className={`mt-0.5 h-5 w-5 shrink-0 ${meta.color}`} aria-hidden="true" />
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <h4 className="text-sm font-semibold text-[#F0F5F2]">{finding.title}</h4>
                          <span className={`text-xs font-medium ${meta.color}`}>
                            {meta.label}
                            {finding.scoreImpact < 0 && (
                              <span className="mr-1.5 font-mono tabular-nums" dir="ltr">
                                ({finding.scoreImpact})
                              </span>
                            )}
                          </span>
                        </div>
                        <p className="mt-1 text-xs sm:text-sm leading-relaxed text-[#9CB0A6]">
                          {finding.description}
                        </p>
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
          )}

          {activeTab === 'malware' && (
            <div className="space-y-6">
              <div className="flex flex-col gap-4 rounded-xl border border-[#1E2B26] bg-[#0B100E] p-5 sm:flex-row sm:items-center sm:justify-between">
                <div className="space-y-1">
                  <h4 className={`font-display text-lg font-semibold ${
                    result.malware.status === 'clean'
                      ? 'text-[#34D399]'
                      : result.malware.status === 'suspicious'
                        ? 'text-[#FBBF24]'
                        : 'text-[#F87171]'
                  }`}>
                    {result.malware.statusLabel}
                  </h4>
                  <p className="text-xs sm:text-sm text-[#9CB0A6]">{result.malware.summary}</p>
                </div>
                <div className="flex items-center gap-6 shrink-0 border-t border-[#1E2B26] pt-3 sm:border-t-0 sm:pt-0 sm:border-r sm:pr-6">
                  <div>
                    <p className="text-xs text-[#6F857B]">نسبة خطر الخبيثات</p>
                    <p className={`font-mono text-2xl font-semibold tabular-nums ${
                      result.malware.riskPercent >= 45 ? 'text-[#F87171]' : result.malware.riskPercent >= 15 ? 'text-[#FBBF24]' : 'text-[#34D399]'
                    }`} dir="ltr">
                      {result.malware.riskPercent}%
                    </p>
                  </div>
                  <div>
                    <p className="text-xs text-[#6F857B]">التهديدات المرصودة</p>
                    <p dir="ltr" className="text-right font-mono text-2xl font-semibold text-[#F0F5F2] tabular-nums">
                      {result.malware.threatsDetected} / {result.malware.checksPerformed}
                    </p>
                  </div>
                </div>
              </div>

              <div className="divide-y divide-[#1E2B26] rounded-xl border border-[#1E2B26] bg-[#0B100E]">
                {result.malware.indicators.map((ind) => {
                  const Icon =
                    ind.severity === 'danger' ? XCircle : ind.severity === 'warning' ? AlertTriangle : CheckCircle2;
                  const color =
                    ind.severity === 'danger' ? 'text-[#F87171]' : ind.severity === 'warning' ? 'text-[#FBBF24]' : 'text-[#34D399]';
                  const statusLabel =
                    ind.severity === 'danger' ? 'تهديد' : ind.severity === 'warning' ? 'اشتباه' : 'آمن';
                  return (
                    <div key={ind.id} className="flex items-start gap-3 p-4">
                      <Icon className={`mt-0.5 h-5 w-5 shrink-0 ${color}`} aria-hidden="true" />
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center justify-between gap-2">
                          <h5 className="text-sm font-semibold text-[#F0F5F2]">{ind.label}</h5>
                          <span className={`text-xs font-medium ${color}`}>{statusLabel}</span>
                        </div>
                        <p className="mt-1 text-xs sm:text-sm text-[#9CB0A6]">{ind.detail}</p>
                      </div>
                    </div>
                  );
                })}
              </div>
              <p className="text-xs text-[#6F857B]">
                ملاحظة: يعتمد هذا الفحص على التحليل البنيوي والسلوكي الفوري للرابط، وترويسات التحميل، ومحتوى HTML دون تنفيذ أي شيفرات برمجية أو تحميل ملفات ضارة على جهازك.
              </p>
            </div>
          )}

          {activeTab === 'ssl' && (
            <div className="grid grid-cols-1 gap-8 lg:grid-cols-2">
              <div>
                <h4 className="mb-4 font-display text-base font-semibold text-[#F0F5F2]">
                  تفاصيل شهادة SSL/TLS
                </h4>
                {result.ssl.available ? (
                  <dl className="divide-y divide-[#1E2B26] rounded-xl border border-[#1E2B26] bg-[#0B100E] text-sm">
                    <div className="flex justify-between gap-4 px-4 py-3">
                      <dt className="text-[#9CB0A6]">حالة التحقق</dt>
                      <dd className={`font-semibold ${result.ssl.valid ? 'text-[#34D399]' : 'text-[#F87171]'}`}>
                        {result.ssl.valid ? 'صالحة وموثوقة' : 'غير موثوقة أو منتهية'}
                      </dd>
                    </div>
                    <div className="flex justify-between gap-4 px-4 py-3">
                      <dt className="text-[#9CB0A6]">الجهة المُصدرة</dt>
                      <dd className="text-left font-mono text-xs text-[#F0F5F2]" dir="ltr">
                        {result.ssl.issuer || 'غير محدد'}
                      </dd>
                    </div>
                    <div className="flex justify-between gap-4 px-4 py-3">
                      <dt className="text-[#9CB0A6]">النطاق المُعتمد</dt>
                      <dd className="text-left font-mono text-xs text-[#F0F5F2]" dir="ltr">
                        {result.ssl.subject || result.hostname}
                      </dd>
                    </div>
                    <div className="flex justify-between gap-4 px-4 py-3">
                      <dt className="text-[#9CB0A6]">بروتوكول التشفير</dt>
                      <dd className="font-mono text-xs text-[#34D399]" dir="ltr">
                        {result.ssl.protocol || '—'}
                      </dd>
                    </div>
                    <div className="flex justify-between gap-4 px-4 py-3">
                      <dt className="text-[#9CB0A6]">خوارزمية التشفير</dt>
                      <dd className="text-left font-mono text-xs text-[#F0F5F2] break-all" dir="ltr">
                        {result.ssl.cipher || '—'}
                      </dd>
                    </div>
                    <div className="flex justify-between gap-4 px-4 py-3">
                      <dt className="text-[#9CB0A6]">تاريخ الإصدار</dt>
                      <dd className="text-xs text-[#F0F5F2] tabular-nums">{formatDateOnly(result.ssl.validFrom)}</dd>
                    </div>
                    <div className="flex justify-between gap-4 px-4 py-3">
                      <dt className="text-[#9CB0A6]">تاريخ الانتهاء</dt>
                      <dd className="text-xs text-[#F0F5F2] tabular-nums">
                        {formatDateOnly(result.ssl.validTo)}
                        {result.ssl.daysRemaining !== null && (
                          <span className="mr-2 text-[#6F857B]">({result.ssl.daysRemaining} يوماً)</span>
                        )}
                      </dd>
                    </div>
                  </dl>
                ) : (
                  <div className="rounded-xl border border-[#1E2B26] bg-[#0B100E] p-6 text-sm text-[#9CB0A6]">
                    {result.protocol !== 'HTTPS'
                      ? 'لا يمتلك هذا الرابط شهادة SSL لأنه يعمل عبر بروتوكول HTTP غير المشفّر.'
                      : 'تعذّر قراءة شهادة SSL لهذا النطاق حالياً (قد يكون الخادم غير متاح أو محجوباً أمنياً).'}
                  </div>
                )}

                {result.ssl.subjectAltNames.length > 0 && (
                  <div className="mt-4">
                    <p className="mb-2 text-xs font-medium text-[#9CB0A6]">النطاقات البديلة المغطاة بالشهادة:</p>
                    <p dir="ltr" className="text-left font-mono text-xs leading-relaxed text-[#6F857B] break-words">
                      {result.ssl.subjectAltNames.join(' · ')}
                    </p>
                  </div>
                )}
              </div>

              <div>
                <h4 className="mb-4 font-display text-base font-semibold text-[#F0F5F2]">
                  سجلات الشبكة و DNS
                </h4>
                <dl className="divide-y divide-[#1E2B26] rounded-xl border border-[#1E2B26] bg-[#0B100E] text-sm">
                  <div className="px-4 py-3 space-y-1">
                    <dt className="text-xs text-[#9CB0A6]">عناوين IPv4</dt>
                    <dd dir="ltr" className="text-left font-mono text-xs text-[#F0F5F2] tabular-nums">
                      {result.dns.ipv4.length ? result.dns.ipv4.join(' · ') : 'لا توجد سجلات'}
                    </dd>
                  </div>
                  <div className="px-4 py-3 space-y-1">
                    <dt className="text-xs text-[#9CB0A6]">عناوين IPv6</dt>
                    <dd dir="ltr" className="text-left font-mono text-xs text-[#F0F5F2] break-all">
                      {result.dns.ipv6.length ? result.dns.ipv6.join(' · ') : 'لا توجد سجلات'}
                    </dd>
                  </div>
                  <div className="px-4 py-3 space-y-1">
                    <dt className="text-xs text-[#9CB0A6]">خوادم الأسماء (NS)</dt>
                    <dd dir="ltr" className="text-left font-mono text-xs text-[#9CB0A6]">
                      {result.dns.ns.length ? result.dns.ns.join(' · ') : 'غير متوفرة'}
                    </dd>
                  </div>
                  <div className="px-4 py-3 space-y-1">
                    <dt className="text-xs text-[#9CB0A6]">خوادم البريد (MX)</dt>
                    <dd dir="ltr" className="text-left font-mono text-xs text-[#9CB0A6]">
                      {result.dns.mx.length ? result.dns.mx.join(' · ') : 'غير متوفرة'}
                    </dd>
                  </div>
                  <div className="px-4 py-3 space-y-1">
                    <dt className="text-xs text-[#9CB0A6]">سجلات CNAME / TXT</dt>
                    <dd className="text-xs text-[#9CB0A6] tabular-nums">
                      {result.dns.cname.length ? result.dns.cname.join(' · ') : 'لا يوجد CNAME'} · عدد TXT: {result.dns.txtCount}
                    </dd>
                  </div>
                </dl>
              </div>
            </div>
          )}

          {activeTab === 'headers' && (
            <div className="overflow-x-auto">
              <table className="w-full min-w-[640px] border-collapse text-right text-sm">
                <thead>
                  <tr className="border-b border-[#1E2B26] text-xs font-medium text-[#6F857B]">
                    <th className="py-3 pl-4 font-medium">الترويسة الأمنية</th>
                    <th className="py-3 px-4 font-medium">الحالة</th>
                    <th className="py-3 px-4 font-medium">القيمة المرصودة</th>
                    <th className="py-3 pr-4 font-medium">الدور الأمني</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1E2B26]">
                  {result.headers.map((header) => (
                    <tr key={header.name} className="transition-colors hover:bg-[#121A17]/60">
                      <td className="py-3.5 pl-4 align-top">
                        <p className="font-medium text-[#F0F5F2]">{header.label}</p>
                        <p dir="ltr" className="mt-0.5 text-left font-mono text-[11px] text-[#6F857B]">
                          {header.name}
                        </p>
                      </td>
                      <td className="py-3.5 px-4 align-top whitespace-nowrap">
                        <span className={`text-xs font-medium ${
                          header.status === 'pass'
                            ? 'text-[#34D399]'
                            : header.status === 'warning'
                              ? 'text-[#FBBF24]'
                              : 'text-[#F87171]'
                        }`}>
                          {header.status === 'pass' ? 'مفعّلة' : header.status === 'warning' ? 'غير مضبوطة' : 'مفقودة'}
                        </span>
                      </td>
                      <td className="py-3.5 px-4 align-top max-w-[240px]">
                        <p dir="ltr" className="text-left font-mono text-xs text-[#9CB0A6] truncate" title={header.value || ''}>
                          {header.value || '—'}
                        </p>
                      </td>
                      <td className="py-3.5 pr-4 align-top text-xs text-[#9CB0A6] leading-relaxed">
                        {header.recommendation}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {activeTab === 'domain' && (
            <div className="grid grid-cols-1 gap-8 lg:grid-cols-2">
              <div>
                <h4 className="mb-4 font-display text-base font-semibold text-[#F0F5F2]">
                  بيانات تسجيل النطاق (RDAP)
                </h4>
                {result.domain.available ? (
                  <dl className="divide-y divide-[#1E2B26] rounded-xl border border-[#1E2B26] bg-[#0B100E] text-sm">
                    <div className="flex justify-between gap-4 px-4 py-3">
                      <dt className="text-[#9CB0A6]">النطاق الأساسي</dt>
                      <dd dir="ltr" className="font-mono text-xs text-[#F0F5F2]">{result.domain.domain}</dd>
                    </div>
                    <div className="flex justify-between gap-4 px-4 py-3">
                      <dt className="text-[#9CB0A6]">المسجّل (Registrar)</dt>
                      <dd className="text-left text-xs text-[#F0F5F2]">{result.domain.registrar || 'غير معلن'}</dd>
                    </div>
                    <div className="flex justify-between gap-4 px-4 py-3">
                      <dt className="text-[#9CB0A6]">تاريخ التسجيل</dt>
                      <dd className="text-xs text-[#F0F5F2] tabular-nums">{formatDateOnly(result.domain.createdAt)}</dd>
                    </div>
                    <div className="flex justify-between gap-4 px-4 py-3">
                      <dt className="text-[#9CB0A6]">تاريخ الانتهاء</dt>
                      <dd className="text-xs text-[#F0F5F2] tabular-nums">{formatDateOnly(result.domain.expiresAt)}</dd>
                    </div>
                    <div className="flex justify-between gap-4 px-4 py-3">
                      <dt className="text-[#9CB0A6]">آخر تحديث</dt>
                      <dd className="text-xs text-[#F0F5F2] tabular-nums">{formatDateOnly(result.domain.updatedAt)}</dd>
                    </div>
                    {result.domain.status.length > 0 && (
                      <div className="px-4 py-3 space-y-1">
                        <dt className="text-xs text-[#9CB0A6]">حالة التسجيل</dt>
                        <dd dir="ltr" className="text-left font-mono text-xs text-[#6F857B]">
                          {result.domain.status.join(' · ')}
                        </dd>
                      </div>
                    )}
                  </dl>
                ) : (
                  <div className="rounded-xl border border-[#1E2B26] bg-[#0B100E] p-6 text-sm text-[#9CB0A6]">
                    لم تتوفر بيانات RDAP عامة لهذا النطاق حالياً (بعض امتدادات النطاقات تحجب معلومات التسجيل العامة).
                  </div>
                )}
              </div>

              <div>
                <h4 className="mb-4 font-display text-base font-semibold text-[#F0F5F2]">
                  مسار إعادة التوجيه
                </h4>
                {result.redirects.length > 0 ? (
                  <ol className="space-y-3 rounded-xl border border-[#1E2B26] bg-[#0B100E] p-4">
                    {result.redirects.map((hop, idx) => (
                      <li key={`${hop.url}-${idx}`} className="flex items-start gap-3">
                        <span className="mt-0.5 flex h-6 w-6 shrink-0 items-center justify-center rounded-md border border-[#2C4038] bg-[#121A17] font-mono text-xs text-[#34D399] tabular-nums">
                          {idx + 1}
                        </span>
                        <div className="min-w-0 flex-1">
                          <div className="flex items-center gap-2 text-xs text-[#9CB0A6]">
                            <span className="font-mono font-semibold text-[#F0F5F2] tabular-nums">
                              HTTP {hop.status}
                            </span>
                            {idx === result.redirects.length - 1 && (
                              <span className="text-[#34D399]">الوجهة النهائية</span>
                            )}
                          </div>
                          <p dir="ltr" className="mt-0.5 text-left font-mono text-xs text-[#6F857B] break-all">
                            {hop.url}
                          </p>
                        </div>
                        {idx < result.redirects.length - 1 && (
                          <ArrowLeft className="mt-1 h-4 w-4 shrink-0 text-[#2C4038]" aria-hidden="true" />
                        )}
                      </li>
                    ))}
                  </ol>
                ) : (
                  <div className="rounded-xl border border-[#1E2B26] bg-[#0B100E] p-6 text-sm text-[#9CB0A6]">
                    لم يقم الرابط بأي إعادة توجيه — الوجهة هي نفس العنوان المدخل مباشرةً.
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
