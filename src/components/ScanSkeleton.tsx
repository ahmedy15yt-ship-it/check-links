export function ScanSkeleton() {
  return (
    <section
      className="mx-auto max-w-6xl px-4 py-10 sm:px-6 lg:px-8"
      aria-live="polite"
      aria-label="جارٍ فحص الرابط وتحليل البيانات"
    >
      <div className="overflow-hidden rounded-2xl border border-[#1E2B26] bg-[#0D1311]">
        <div className="relative h-1 w-full overflow-hidden bg-[#121A17]">
          <div className="animate-scan-bar absolute inset-y-0 right-0 w-1/2 bg-gradient-to-l from-transparent via-[#10B981] to-transparent" />
        </div>
        <div className="p-6 sm:p-8">
          <p className="mb-6 text-sm font-medium text-[#34D399]">
            جارٍ تحليل بنية الرابط، التحقق من شهادة SSL، جلب بيانات الموقع، وفحص مؤشرات البرمجيات الخبيثة...
          </p>
          <div className="flex flex-col gap-6 md:flex-row md:items-center">
            <div className="h-[148px] w-[148px] shrink-0 rounded-full border-8 border-[#16201C] bg-[#121A17]" />
            <div className="flex-1 space-y-3">
              <div className="h-7 w-48 rounded-lg bg-[#16201C]" />
              <div className="h-4 w-full max-w-xl rounded bg-[#121A17]" />
              <div className="h-4 w-3/4 max-w-md rounded bg-[#121A17]" />
              <div className="mt-4 h-10 w-64 rounded-lg bg-[#121A17]" />
            </div>
          </div>

          <div className="mt-8 grid grid-cols-2 gap-4 lg:grid-cols-4">
            {[1, 2, 3, 4].map((i) => (
              <div key={i} className="rounded-xl border border-[#1E2B26] bg-[#0B100E] p-4 space-y-2.5">
                <div className="h-3.5 w-24 rounded bg-[#16201C]" />
                <div className="h-6 w-20 rounded bg-[#121A17]" />
              </div>
            ))}
          </div>

          <div className="mt-8 space-y-4">
            {[1, 2, 3, 4, 5].map((i) => (
              <div key={i} className="space-y-2">
                <div className="flex justify-between">
                  <div className="h-4 w-44 rounded bg-[#16201C]" />
                  <div className="h-4 w-12 rounded bg-[#16201C]" />
                </div>
                <div className="h-2 w-full rounded-full bg-[#121A17]" />
              </div>
            ))}
          </div>
        </div>
      </div>
    </section>
  );
}
