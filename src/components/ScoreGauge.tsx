import type { VerdictLevel } from '../types/scan';

interface ScoreGaugeProps {
  score: number;
  grade: string;
  verdict: VerdictLevel;
}

export function ScoreGauge({ score, grade, verdict }: ScoreGaugeProps) {
  const size = 148;
  const stroke = 10;
  const radius = (size - stroke) / 2;
  const circumference = 2 * Math.PI * radius;
  const clamped = Math.max(0, Math.min(100, score));
  const offset = circumference - (clamped / 100) * circumference;

  const palette =
    verdict === 'safe'
      ? { stroke: '#10B981', track: '#132A22', text: 'text-[#34D399]', label: 'آمن' }
      : verdict === 'warning'
        ? { stroke: '#F59E0B', track: '#2B220F', text: 'text-[#FBBF24]', label: 'تحذير' }
        : { stroke: '#EF4444', track: '#2D1414', text: 'text-[#F87171]', label: 'خطر' };

  return (
    <div
      className="relative flex h-[148px] w-[148px] shrink-0 items-center justify-center"
      role="img"
      aria-label={`درجة الأمان ${clamped} من 100 بتقييم ${grade}`}
    >
      <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} className="-rotate-90">
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke={palette.track}
          strokeWidth={stroke}
        />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke={palette.stroke}
          strokeWidth={stroke}
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={offset}
          style={{ transition: 'stroke-dashoffset 0.7s cubic-bezier(0.16, 1, 0.3, 1)' }}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
        <span className={`font-mono text-4xl font-semibold leading-none tabular-nums ${palette.text}`}>
          {clamped}
        </span>
        <span className="mt-1.5 text-xs text-[#9CB0A6]">من 100</span>
        <span className="mt-1 font-mono text-[11px] font-medium tracking-wider text-[#6F857B]">
          {grade} · {palette.label}
        </span>
      </div>
    </div>
  );
}
