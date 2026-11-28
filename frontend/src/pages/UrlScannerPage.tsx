import { useState } from "react";
import { ArrowRight, Link2, Loader2 } from "lucide-react";
import { api } from "../api/client";
import type { UrlAnalysisResponse } from "../types/api";
import { ErrorBanner, RiskBadge } from "../components/RiskBadge";

interface UrlScannerPageProps {
  onSendToInvestigate: (url: string) => void;
}

export function UrlScannerPage({ onSendToInvestigate }: UrlScannerPageProps) {
  const [urlInput, setUrlInput] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<UrlAnalysisResponse | null>(null);

  const handleScan = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = urlInput.trim();
    if (!trimmed) {
      setError("Please enter an HTTP or HTTPS URL.");
      return;
    }
    setLoading(true);
    setError(null);
    setResult(null);
    try {
      const res = await api.analyzeUrl(trimmed);
      setResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "URL analysis failed.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-6">
        <div className="flex items-center gap-2">
          <Link2 className="h-5 w-5 text-cyan-400" />
          <h2 className="text-lg font-bold text-slate-100">Static URL Scanner</h2>
        </div>
        <p className="mt-1 text-xs text-slate-400">
          Purely offline lexical, structural, IDN/punycode, and entropy inspection (POST /api/analyze/url).
        </p>

        <form onSubmit={handleScan} className="mt-4 flex flex-col gap-3 sm:flex-row">
          <input
            type="text"
            value={urlInput}
            onChange={(e) => setUrlInput(e.target.value)}
            placeholder="https://sbi-yono-kyc-update.xyz/login"
            className="flex-1 rounded-xl border border-slate-700 bg-slate-950 px-4 py-2.5 text-sm text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
          />
          <button
            type="submit"
            disabled={loading}
            className="inline-flex items-center justify-center gap-2 rounded-xl bg-cyan-500 px-5 py-2.5 text-sm font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-50 transition"
          >
            {loading && <Loader2 className="h-4 w-4 animate-spin" />}
            {loading ? "Scanning..." : "Scan URL"}
          </button>
        </form>
      </div>

      <ErrorBanner message={error} />

      {result && (
        <div className="space-y-5 rounded-2xl border border-slate-800 bg-slate-900/70 p-6">
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div className="space-y-1.5">
              <div className="text-xs font-mono text-slate-400">{result.scan_id}</div>
              <div className="text-base font-semibold text-slate-100 break-all">
                {result.normalized_url}
              </div>
              <div className="flex flex-wrap items-center gap-2 pt-1">
                <RiskBadge value={result.risk_level} />
                <RiskBadge value={result.classification} />
                <span className="text-xs text-slate-300">
                  Risk Score:{" "}
                  <strong className="text-cyan-300">
                    {result.risk_score === null ? "Inconclusive (null)" : `${result.risk_score}/100`}
                  </strong>
                </span>
              </div>
            </div>

            <button
              type="button"
              onClick={() => onSendToInvestigate(result.normalized_url)}
              className="inline-flex items-center gap-1.5 rounded-xl border border-cyan-500/40 bg-cyan-500/10 px-3.5 py-2 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/20 transition"
            >
              Run Full PhishingDNA Investigation
              <ArrowRight className="h-3.5 w-3.5" />
            </button>
          </div>

          {/* Evidence */}
          <div>
            <h3 className="text-sm font-semibold text-slate-200 mb-2">
              Evidence ({result.evidence.length})
            </h3>
            {result.evidence.length === 0 ? (
              <p className="text-xs text-slate-400">No suspicious static URL indicators detected.</p>
            ) : (
              <ul className="space-y-2">
                {result.evidence.map((ev) => (
                  <li
                    key={ev.id}
                    className="rounded-xl border border-slate-800 bg-slate-950/70 p-3 text-xs"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-slate-100">{ev.title}</span>
                      <RiskBadge value={ev.severity} />
                    </div>
                    <p className="mt-1 text-slate-300">{ev.description}</p>
                  </li>
                ))}
              </ul>
            )}
          </div>

          <div className="grid gap-4 md:grid-cols-2">
            <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-4">
              <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-300 mb-2">
                Recommendations
              </h4>
              <ul className="space-y-1 text-xs text-slate-300 list-disc pl-4">
                {result.recommendations.map((rec, i) => (
                  <li key={i}>{rec}</li>
                ))}
              </ul>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-4">
              <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-300 mb-2">
                Limitations
              </h4>
              <ul className="space-y-1 text-xs text-slate-400 list-disc pl-4">
                {result.limitations.map((lim, i) => (
                  <li key={i}>{lim}</li>
                ))}
              </ul>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
