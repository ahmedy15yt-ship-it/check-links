import { useCallback, useEffect, useRef, useState } from 'react';
import { Header, type AppView } from './components/Header';
import { HeroScanner } from './components/HeroScanner';
import { ScanSkeleton } from './components/ScanSkeleton';
import { ScanReport } from './components/ScanReport';
import { HistorySection } from './components/HistorySection';
import { CriteriaSection } from './components/CriteriaSection';
import { normalizeInputUrl } from './utils/urlAnalysis';
import {
  clearScanHistory,
  loadScanHistory,
  removeHistoryEntry,
  upsertHistoryEntry,
} from './utils/storage';
import type { HistoryEntry, ScanResult } from './types/scan';

export default function App() {
  const [activeView, setActiveView] = useState<AppView>('scanner');
  const [urlInput, setUrlInput] = useState('');
  const [isScanning, setIsScanning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [activeResult, setActiveResult] = useState<ScanResult | null>(null);
  const [history, setHistory] = useState<HistoryEntry[]>([]);
  const inputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    setHistory(loadScanHistory());
  }, []);

  const focusScanner = useCallback(() => {
    setActiveView('scanner');
    window.scrollTo({ top: 0, behavior: 'smooth' });
    setTimeout(() => inputRef.current?.focus(), 120);
  }, []);

  const runScan = useCallback(async (overrideUrl?: string) => {
    const raw = typeof overrideUrl === 'string' ? overrideUrl : urlInput;
    const validation = normalizeInputUrl(raw);
    if (!validation.ok) {
      setError(validation.error);
      setActiveView('scanner');
      return;
    }

    setError(null);
    setActiveView('scanner');
    setIsScanning(true);
    setUrlInput(raw.trim());

    try {
      const response = await fetch('/api/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: raw.trim() }),
      });

      const payload = await response.json();
      if (!response.ok) {
        setError(typeof payload?.error === 'string' ? payload.error : 'تعذّر إتمام فحص الرابط حالياً.');
        return;
      }

      const scanResult = payload as ScanResult;
      setActiveResult(scanResult);
      setHistory((prev) => upsertHistoryEntry(prev, scanResult));
    } catch {
      setError('تعذّر الاتصال بخادم الفحص. يرجى المحاولة مرة أخرى بعد لحظات.');
    } finally {
      setIsScanning(false);
    }
  }, [urlInput]);

  const handleViewFromHistory = useCallback((result: ScanResult) => {
    setActiveResult(result);
    setUrlInput(result.inputUrl);
    setError(null);
    setActiveView('scanner');
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }, []);

  const handleDeleteHistory = useCallback((id: string) => {
    setHistory((prev) => removeHistoryEntry(prev, id));
  }, []);

  const handleClearHistory = useCallback(() => {
    setHistory(clearScanHistory());
  }, []);

  const handleNewScan = useCallback(() => {
    setError(null);
    setUrlInput('');
    focusScanner();
  }, [focusScanner]);

  return (
    <div className="flex min-h-screen flex-col bg-[#070A09] text-[#F0F5F2]">
      <Header
        activeView={activeView}
        historyCount={history.length}
        onNavigate={setActiveView}
        onNewScan={handleNewScan}
      />

      <main className="flex-1">
        {activeView === 'scanner' && (
          <>
            <HeroScanner
              urlInput={urlInput}
              onUrlChange={(val) => {
                setUrlInput(val);
                if (error) setError(null);
              }}
              onSubmit={runScan}
              isScanning={isScanning}
              error={error}
              hasActiveReport={Boolean(activeResult || isScanning)}
              inputRef={inputRef}
            />

            {isScanning && <ScanSkeleton />}

            {!isScanning && activeResult && (
              <ScanReport
                result={activeResult}
                onRescan={runScan}
                isScanning={isScanning}
              />
            )}

            {/* Compact recent history preview below scanner when user has scans */}
            {!isScanning && history.length > 0 && (
              <section className="mx-auto max-w-6xl px-4 pb-16 pt-4 sm:px-6 lg:px-8">
                <div className="flex items-center justify-between border-b border-[#1E2B26] pb-3">
                  <h2 className="font-display text-base font-semibold text-[#F0F5F2]">
                    آخر الفحوصات المحفوظة
                  </h2>
                  <button
                    type="button"
                    onClick={() => setActiveView('history')}
                    className="text-xs font-medium text-[#34D399] transition-colors hover:text-[#6EE7B7] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#10B981] rounded px-1"
                  >
                    عرض السجل الكامل ({history.length})
                  </button>
                </div>
                <div className="mt-3 divide-y divide-[#1E2B26] rounded-2xl border border-[#1E2B26] bg-[#0D1311]">
                  {history.slice(0, 4).map(({ id, result }) => (
                    <div
                      key={id}
                      className="flex flex-col gap-2 px-5 py-3.5 sm:flex-row sm:items-center sm:justify-between hover:bg-[#121A17]/60 transition-colors"
                    >
                      <button
                        type="button"
                        onClick={() => handleViewFromHistory(result)}
                        className="min-w-0 flex-1 text-right focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#10B981] rounded"
                      >
                        <p dir="auto" className="text-right text-sm font-medium text-[#F0F5F2] truncate">
                          {result.metadata.title || result.hostname}
                        </p>
                        <p dir="ltr" className="text-right font-mono text-xs text-[#6F857B] truncate">
                          {result.normalizedUrl}
                        </p>
                      </button>
                      <div className="flex items-center gap-4 shrink-0 text-xs">
                        <span className={`font-semibold ${
                          result.verdict === 'safe'
                            ? 'text-[#34D399]'
                            : result.verdict === 'warning'
                              ? 'text-[#FBBF24]'
                              : 'text-[#F87171]'
                        }`}>
                          {result.verdict === 'safe' ? 'آمن' : result.verdict === 'warning' ? 'تحذير' : 'خطر'}
                        </span>
                        <span className="font-mono font-semibold text-[#F0F5F2] tabular-nums" dir="ltr">
                          {result.score}/100
                        </span>
                        <button
                          type="button"
                          onClick={() => runScan(result.inputUrl)}
                          className="text-[#9CB0A6] underline decoration-[#2C4038] underline-offset-4 hover:text-[#34D399]"
                        >
                          إعادة فحص
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              </section>
            )}
          </>
        )}

        {activeView === 'history' && (
          <HistorySection
            entries={history}
            onViewReport={handleViewFromHistory}
            onRescan={runScan}
            onDelete={handleDeleteHistory}
            onClearAll={handleClearHistory}
            onStartNewScan={focusScanner}
            isScanning={isScanning}
          />
        )}

        {activeView === 'criteria' && (
          <CriteriaSection onStartScan={focusScanner} />
        )}
      </main>

      <footer className="border-t border-[#1E2B26] bg-[#060908] py-6">
        <div className="mx-auto flex max-w-6xl flex-col items-center justify-between gap-3 px-4 text-xs text-[#6F857B] sm:flex-row sm:px-6 lg:px-8">
          <p>مِرصاد · أداة فحص الروابط وتحليل أمان المواقع</p>
          <div className="flex items-center gap-5">
            <button
              type="button"
              onClick={() => setActiveView('scanner')}
              className="transition-colors hover:text-[#34D399]"
            >
              الفحص
            </button>
            <button
              type="button"
              onClick={() => setActiveView('history')}
              className="transition-colors hover:text-[#34D399]"
            >
              السجل
            </button>
            <button
              type="button"
              onClick={() => setActiveView('criteria')}
              className="transition-colors hover:text-[#34D399]"
            >
              معايير الأمان
            </button>
          </div>
        </div>
      </footer>
    </div>
  );
}
