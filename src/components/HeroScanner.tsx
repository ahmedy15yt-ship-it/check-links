import { useRef, type FormEvent } from 'react';
import { ClipboardPaste, Search, X, AlertCircle, ShieldCheck, Lock, FileSearch, Globe } from 'lucide-react';

interface HeroScannerProps {
  urlInput: string;
  onUrlChange: (val: string) => void;
  onSubmit: (rawUrl?: string) => void;
  isScanning: boolean;
  error: string | null;
  hasActiveReport: boolean;
  inputRef: React.RefObject<HTMLInputElement | null>;
}

const SAMPLE_LINKS = [
  {
    label: 'موقع آمن (example.com)',
    url: 'https://example.com',
    kind: 'safe' as const,
  },
  {
    label: 'نموذج تصيد (اختبار خطر)',
    url: 'http://secure-paypal-login-verify.tk/account@fake.example/update',
    kind: 'danger' as const,
  },
  {
    label: 'ملف تنفيذي (اختبار برمجيات خبيثة)',
    url: 'http://free-bonus-download.xyz/invoice.pdf.exe',
    kind: 'danger' as const,
  },
];

export function HeroScanner({
  urlInput,
  onUrlChange,
  onSubmit,
  isScanning,
  error,
  hasActiveReport,
  inputRef,
}: HeroScannerProps) {
  const formRef = useRef<HTMLFormElement>(null);

  const handleFormSubmit = (e: FormEvent) => {
    e.preventDefault();
    onSubmit();
  };

  const handlePaste = async () => {
    try {
      const text = await navigator.clipboard.readText();
      if (text) {
        onUrlChange(text.trim());
        inputRef.current?.focus();
      }
    } catch {
      inputRef.current?.focus();
    }
  };

  return (
    <section
      className={`relative overflow-hidden border-b border-[#1E2B26] ${
        hasActiveReport ? 'py-10 sm:py-12' : 'py-16 sm:py-24'
      }`}
    >
      {/* Luxury Obsidian & Emerald Architectural Artwork Backdrop */}
      <div className="pointer-events-none absolute inset-0" aria-hidden="true">
        <img
          src="/src/assets/images/obsidian_emerald_hero_1798345790109.jpg"
          alt=""
          referrerPolicy="no-referrer"
          className="h-full w-full object-cover opacity-55"
        />
        <div className="absolute inset-0 bg-gradient-to-b from-[#070A09]/75 via-[#070A09]/82 to-[#070A09]" />
        <div className="absolute inset-0 bg-[radial-gradient(ellipse_at_top,rgba(16,185,129,0.12),transparent_58%)]" />
      </div>

      <div className="relative mx-auto max-w-4xl px-4 sm:px-6 lg:px-8 text-center">
        {!hasActiveReport && (
          <>
            <p className="mb-4 text-xs sm:text-sm font-medium tracking-wide text-[#34D399]">
              فحص فوري · تحليل الشهادات · كشف البرمجيات الخبيثة
            </p>
            <h1 className="mx-auto max-w-2xl font-display text-3xl sm:text-5xl font-bold leading-[1.22] tracking-tight text-[#F0F5F2]">
              تحقّق من أمان أي رابط قبل أن تفتحه
            </h1>
            <p className="mx-auto mt-5 max-w-xl text-sm sm:text-base leading-relaxed text-[#9CB0A6]">
              أدخل عنوان أي موقع أو رابط مشبوه لتحصل على تقييم أمني دقيق، وحالة شهادة SSL،
              وفحص مؤشرات البرمجيات الخبيثة، وتقسيم المخاطر بنسب مئوية واضحة.
            </p>
          </>
        )}

        {hasActiveReport && (
          <div className="mx-auto mb-5 max-w-3xl text-right">
            <h1 className="font-display text-xl sm:text-2xl font-semibold text-[#F0F5F2]">
              فحص رابط آخر
            </h1>
          </div>
        )}

        <form
          ref={formRef}
          onSubmit={handleFormSubmit}
          className={`${hasActiveReport ? '' : 'mt-10'} mx-auto max-w-3xl`}
          noValidate
        >
          <label htmlFor="url-scanner-input" className="sr-only">
            أدخل رابط الموقع للفحص
          </label>
          <div className="flex flex-col sm:flex-row items-stretch gap-2.5 rounded-2xl border border-[#2C4038] bg-[#0D1311]/95 p-2 shadow-[0_24px_60px_-20px_rgba(0,0,0,0.85)] transition-colors focus-within:border-[#10B981]">
            <div className="relative flex flex-1 items-center min-w-0">
              <Search
                className="pointer-events-none mr-3.5 h-5 w-5 shrink-0 text-[#6F857B]"
                aria-hidden="true"
              />
              <input
                ref={inputRef}
                id="url-scanner-input"
                type="text"
                inputMode="url"
                dir="ltr"
                value={urlInput}
                onChange={(e) => onUrlChange(e.target.value)}
                placeholder="https://example.com"
                autoComplete="off"
                spellCheck={false}
                className="h-12 w-full bg-transparent px-3 text-left font-mono text-sm sm:text-base text-[#F0F5F2] placeholder:text-[#5B7066] focus:outline-none"
                disabled={isScanning}
              />
              {urlInput && !isScanning && (
                <button
                  type="button"
                  onClick={() => {
                    onUrlChange('');
                    inputRef.current?.focus();
                  }}
                  className="ml-1.5 flex h-9 w-9 shrink-0 items-center justify-center rounded-lg text-[#9CB0A6] transition-colors hover:bg-[#16201C] hover:text-[#F0F5F2] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#10B981]"
                  aria-label="مسح الرابط"
                >
                  <X className="h-4 w-4" aria-hidden="true" />
                </button>
              )}
              {!urlInput && !isScanning && (
                <button
                  type="button"
                  onClick={handlePaste}
                  className="ml-1.5 flex shrink-0 items-center gap-1.5 rounded-lg border border-[#1E2B26] bg-[#121A17] px-3 py-2 text-xs font-medium text-[#9CB0A6] transition-colors hover:border-[#2C4038] hover:text-[#F0F5F2] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#10B981] whitespace-nowrap"
                  aria-label="لصق رابط من الحافظة"
                >
                  <ClipboardPaste className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>لصق</span>
                </button>
              )}
            </div>

            <button
              type="submit"
              disabled={isScanning}
              className="flex h-12 shrink-0 items-center justify-center gap-2 rounded-xl bg-[#10B981] px-7 text-sm sm:text-base font-semibold text-[#04120D] transition-colors hover:bg-[#34D399] active:bg-[#059669] disabled:cursor-not-allowed disabled:opacity-60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#A7F3D0] focus-visible:ring-offset-2 focus-visible:ring-offset-[#0D1311] whitespace-nowrap"
            >
              {isScanning ? (
                <>
                  <span
                    className="h-4 w-4 rounded-full border-2 border-[#04120D]/30 border-t-[#04120D] animate-spin"
                    aria-hidden="true"
                  />
                  <span>جارٍ الفحص...</span>
                </>
              ) : (
                <span>فحص الرابط</span>
              )}
            </button>
          </div>

          {error && (
            <div
              role="alert"
              className="mt-4 flex items-start gap-2.5 rounded-xl border border-[#521B1B] bg-[#1F0C0C]/90 px-4 py-3 text-right text-sm text-[#FCA5A5]"
            >
              <AlertCircle className="mt-0.5 h-4.5 w-4.5 shrink-0 text-[#EF4444]" aria-hidden="true" />
              <span>{error}</span>
            </div>
          )}

          {/* Quick sample test links */}
          <div className="mt-5 flex flex-wrap items-center justify-center gap-x-4 gap-y-2 text-xs text-[#6F857B]">
            <span>جرّب سريعاً:</span>
            {SAMPLE_LINKS.map((sample) => (
              <button
                key={sample.url}
                type="button"
                disabled={isScanning}
                onClick={() => {
                  onUrlChange(sample.url);
                  onSubmit(sample.url);
                }}
                className="underline decoration-[#2C4038] underline-offset-4 transition-colors hover:text-[#34D399] hover:decoration-[#10B981] disabled:opacity-50 whitespace-nowrap focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#10B981] rounded px-0.5"
              >
                {sample.label}
              </button>
            ))}
          </div>
        </form>

        {/* Quiet 4-pillar capability strip on initial empty state */}
        {!hasActiveReport && (
          <div className="mx-auto mt-16 grid max-w-4xl grid-cols-1 gap-px overflow-hidden rounded-2xl border border-[#1E2B26] bg-[#1E2B26] sm:grid-cols-2 lg:grid-cols-4 text-right">
            <div className="bg-[#0B100E] p-5">
              <ShieldCheck className="mb-3 h-5 w-5 text-[#10B981]" strokeWidth={1.75} aria-hidden="true" />
              <h2 className="text-sm font-semibold text-[#F0F5F2]">تقييم أمان فوري</h2>
              <p className="mt-1.5 text-xs leading-relaxed text-[#9CB0A6]">
                حكم واضح (آمن / تحذير / خطر) مع درجة رقمية دقيقة من 100.
              </p>
            </div>
            <div className="bg-[#0B100E] p-5">
              <Lock className="mb-3 h-5 w-5 text-[#10B981]" strokeWidth={1.75} aria-hidden="true" />
              <h2 className="text-sm font-semibold text-[#F0F5F2]">فحص شهادة SSL</h2>
              <p className="mt-1.5 text-xs leading-relaxed text-[#9CB0A6]">
                التحقق من الجهة المُصدرة، الصلاحية، التشفير والأيام المتبقية.
              </p>
            </div>
            <div className="bg-[#0B100E] p-5">
              <FileSearch className="mb-3 h-5 w-5 text-[#10B981]" strokeWidth={1.75} aria-hidden="true" />
              <h2 className="text-sm font-semibold text-[#F0F5F2]">رصد البرمجيات الخبيثة</h2>
              <p className="mt-1.5 text-xs leading-relaxed text-[#9CB0A6]">
                كشف الملفات التنفيذية والإطارات المخفية والشيفرات المموهة.
              </p>
            </div>
            <div className="bg-[#0B100E] p-5">
              <Globe className="mb-3 h-5 w-5 text-[#10B981]" strokeWidth={1.75} aria-hidden="true" />
              <h2 className="text-sm font-semibold text-[#F0F5F2]">معلومات الموقع الكاملة</h2>
              <p className="mt-1.5 text-xs leading-relaxed text-[#9CB0A6]">
                جلب العنوان، الوصف، سجلات DNS، ترويسات الحماية وعمر النطاق.
              </p>
            </div>
          </div>
        )}
      </div>
    </section>
  );
}
