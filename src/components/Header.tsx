import { ShieldCheck } from 'lucide-react';

export type AppView = 'scanner' | 'history' | 'criteria';

interface HeaderProps {
  activeView: AppView;
  historyCount: number;
  onNavigate: (view: AppView) => void;
  onNewScan: () => void;
}

export function Header({ activeView, historyCount, onNavigate, onNewScan }: HeaderProps) {
  return (
    <header className="sticky top-0 z-40 border-b border-[#1E2B26] bg-[#070A09]/92 backdrop-blur-md">
      <div className="mx-auto flex h-16 max-w-6xl items-center justify-between gap-2 sm:gap-8 px-3 sm:px-6 lg:px-8">
        {/* Zone 1: Single brand wordmark */}
        <button
          type="button"
          onClick={() => onNavigate('scanner')}
          className="flex items-center gap-2 whitespace-nowrap shrink-0 text-[#F0F5F2] transition-opacity hover:opacity-90 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#10B981] rounded-md px-0.5 sm:px-1"
          aria-label="العودة إلى صفحة مِرصاد الرئيسية"
        >
          <span className="flex h-8 w-8 items-center justify-center rounded-lg border border-[#134E3A] bg-[#0A1F18] text-[#34D399]">
            <ShieldCheck className="h-4.5 w-4.5" strokeWidth={2} aria-hidden="true" />
          </span>
          <span className="font-display text-base sm:text-lg font-bold tracking-tight">مِرصاد</span>
        </button>

        {/* Zone 2: Clean single-line navigation links */}
        <nav className="flex items-center gap-4 sm:gap-7 text-xs sm:text-sm font-medium" aria-label="التنقل الرئيسي">
          <button
            type="button"
            onClick={() => onNavigate('scanner')}
            className={`relative whitespace-nowrap shrink-0 py-1.5 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#10B981] rounded ${
              activeView === 'scanner'
                ? 'text-[#34D399]'
                : 'text-[#9CB0A6] hover:text-[#F0F5F2]'
            }`}
          >
            الفحص
            {activeView === 'scanner' && (
              <span className="absolute inset-x-0 -bottom-[17px] h-[2px] bg-[#10B981]" aria-hidden="true" />
            )}
          </button>

          <button
            type="button"
            onClick={() => onNavigate('history')}
            className={`relative whitespace-nowrap shrink-0 py-1.5 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#10B981] rounded ${
              activeView === 'history'
                ? 'text-[#34D399]'
                : 'text-[#9CB0A6] hover:text-[#F0F5F2]'
            }`}
          >
            السجل
            {historyCount > 0 && (
              <span className="mr-1 font-mono text-[11px] sm:text-xs tabular-nums text-[#6F857B]">
                ({historyCount})
              </span>
            )}
            {activeView === 'history' && (
              <span className="absolute inset-x-0 -bottom-[17px] h-[2px] bg-[#10B981]" aria-hidden="true" />
            )}
          </button>

          <button
            type="button"
            onClick={() => onNavigate('criteria')}
            className={`relative whitespace-nowrap shrink-0 py-1.5 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#10B981] rounded hidden sm:inline-flex ${
              activeView === 'criteria'
                ? 'text-[#34D399]'
                : 'text-[#9CB0A6] hover:text-[#F0F5F2]'
            }`}
          >
            معايير الأمان
            {activeView === 'criteria' && (
              <span className="absolute inset-x-0 -bottom-[17px] h-[2px] bg-[#10B981]" aria-hidden="true" />
            )}
          </button>
        </nav>

        {/* Zone 3: Single primary action */}
        <button
          type="button"
          onClick={onNewScan}
          className="whitespace-nowrap shrink-0 rounded-lg border border-[#10B981]/40 bg-[#0A1F18] px-3 sm:px-4 py-2 text-xs sm:text-sm font-medium text-[#A7F3D0] transition-colors hover:border-[#10B981] hover:bg-[#10B981]/15 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#10B981]"
        >
          <span className="sm:hidden">فحص جديد</span>
          <span className="hidden sm:inline">فحص رابط جديد</span>
        </button>
      </div>
    </header>
  );
}
