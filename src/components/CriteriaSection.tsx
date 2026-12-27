import { Lock, Bug, ShieldAlert, FileCode2, Globe } from 'lucide-react';

const CRITERIA_ITEMS = [
  {
    number: '01',
    title: 'بنية الرابط والتصيد وانتحال الهوية',
    weight: 'حتى 25% من التقييم',
    description:
      'يفحص مِرصاد العلامات الدالة على التصيد مثل انتحال أسماء العلامات التجارية، استخدام الرمز @ للتمويه، عناوين IP المباشرة، الترميز الدولي (Punycode)، كثرة النطاقات الفرعية، الامتدادات عالية المخاطر، ومعامِلات التوجيه الخارجي.',
    Icon: ShieldAlert,
  },
  {
    number: '02',
    title: 'مؤشرات البرمجيات الخبيثة',
    weight: 'فحص سلوكي وبنيوي فوري',
    description:
      'يتحقق المحرك من الامتدادات التنفيذية وحيل الامتداد المزدوج، وترويسات التحميل الثنائية، ووجود إطارات مخفية أو شيفرات JavaScript مموهة أو توقيعات تعدين مخفية داخل الصفحة دون تشغيل أي محتوى ضار.',
    Icon: Bug,
  },
  {
    number: '03',
    title: 'التشفير وشهادة SSL/TLS',
    weight: 'حتى 40% (بروتوكول + شهادة)',
    description:
      'يتصل مِرصاد مباشرة بخادم HTTPS لقراءة الشهادة الرقمية الفعلية والتحقق من الجهة المُصدرة، صلاحية التاريخ، عدد الأيام المتبقية، وبروتوكول التشفير، واكتشاف أي خفض أمني أثناء إعادة التوجيه.',
    Icon: Lock,
  },
  {
    number: '04',
    title: 'ترويسات حماية المتصفح',
    weight: 'حتى 15% من التقييم',
    description:
      'يراجع سبع ترويسات أمنية قياسية هي HSTS و CSP و X-Frame-Options و X-Content-Type-Options و Referrer-Policy و Permissions-Policy و COOP لقياس متانة الحماية الإضافية التي يوفرها الموقع.',
    Icon: FileCode2,
  },
  {
    number: '05',
    title: 'موثوقية النطاق وسجلات DNS',
    weight: 'حتى 20% من التقييم',
    description:
      'يستعلم عن سجلات DNS النشطة (IPv4/IPv6/NS/MX/CNAME/TXT) وبيانات التسجيل العامة عبر بروتوكول RDAP لمعرفة عمر النطاق وتاريخ تسجيله وانتهائه، حيث تُعد النطاقات الحديثة جداً أكثر عرضة لإساءة الاستخدام.',
    Icon: Globe,
  },
];

export function CriteriaSection({ onStartScan }: { onStartScan: () => void }) {
  return (
    <section
      className="animate-fade-up mx-auto max-w-5xl px-4 py-12 sm:px-6 lg:px-8 space-y-10"
      aria-label="معايير تقييم الأمان"
    >
      <div className="border-b border-[#1E2B26] pb-6">
        <h1 className="font-display text-2xl sm:text-3xl font-bold text-[#F0F5F2]">
          كيف يقيّم مِرصاد أمان الروابط؟
        </h1>
        <p className="mt-2 max-w-2xl text-sm sm:text-base leading-relaxed text-[#9CB0A6]">
          كل درجة أمان وكل نسبة خطر يعرضها مِرصاد ناتجة عن فحوصات فنية حقيقية ومباشرة دون تخمين أو أرقام عشوائية.
        </p>
      </div>

      <div className="divide-y divide-[#1E2B26] rounded-2xl border border-[#1E2B26] bg-[#0D1311]">
        {CRITERIA_ITEMS.map(({ number, title, weight, description, Icon }) => (
          <article key={number} className="flex flex-col gap-4 p-6 sm:flex-row sm:items-start sm:gap-6">
            <div className="flex items-center gap-3 sm:flex-col sm:items-center sm:w-16 shrink-0">
              <span className="flex h-11 w-11 items-center justify-center rounded-xl border border-[#134E3A] bg-[#0A1F18] text-[#34D399]">
                <Icon className="h-5 w-5" aria-hidden="true" />
              </span>
              <span className="font-mono text-xs text-[#6F857B] tabular-nums">{number}</span>
            </div>
            <div className="min-w-0 flex-1 space-y-1.5">
              <div className="flex flex-wrap items-baseline justify-between gap-2">
                <h2 className="font-display text-lg font-semibold text-[#F0F5F2]">{title}</h2>
                <span className="text-xs font-medium text-[#34D399]">{weight}</span>
              </div>
              <p className="text-sm leading-relaxed text-[#9CB0A6]">{description}</p>
            </div>
          </article>
        ))}
      </div>

      <div className="grid grid-cols-1 gap-px overflow-hidden rounded-2xl border border-[#1E2B26] bg-[#1E2B26] sm:grid-cols-3 text-right">
        <div className="bg-[#0A1F18]/50 p-5">
          <p className="font-mono text-sm font-semibold text-[#34D399]" dir="ltr">78 – 100</p>
          <p className="mt-1 font-display text-base font-semibold text-[#F0F5F2]">آمن للاستخدام</p>
          <p className="mt-1 text-xs leading-relaxed text-[#9CB0A6]">
            اتصال مشفّر وسليم دون مؤشرات تصيد أو برمجيات خبيثة خطيرة.
          </p>
        </div>
        <div className="bg-[#1A1408]/60 p-5">
          <p className="font-mono text-sm font-semibold text-[#FBBF24]" dir="ltr">50 – 77</p>
          <p className="mt-1 font-display text-base font-semibold text-[#F0F5F2]">تحذير — توخّ الحذر</p>
          <p className="mt-1 text-xs leading-relaxed text-[#9CB0A6]">
            نقص في الحماية أو إشارات بنيوية تستوجب التحقق من مصدر الرابط.
          </p>
        </div>
        <div className="bg-[#1C0B0B]/70 p-5">
          <p className="font-mono text-sm font-semibold text-[#F87171]" dir="ltr">0 – 49</p>
          <p className="mt-1 font-display text-base font-semibold text-[#F0F5F2]">خطر — تجنّب الفتح</p>
          <p className="mt-1 text-xs leading-relaxed text-[#9CB0A6]">
            مؤشرات خطورة عالية مرتبطة بالتصيد أو انتحال الهوية أو الملفات الضارة.
          </p>
        </div>
      </div>

      <div className="flex justify-center pt-2">
        <button
          type="button"
          onClick={onStartScan}
          className="rounded-xl bg-[#10B981] px-7 py-3 text-sm font-semibold text-[#04120D] transition-colors hover:bg-[#34D399] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#A7F3D0]"
        >
          العودة لفحص رابط
        </button>
      </div>
    </section>
  );
}
