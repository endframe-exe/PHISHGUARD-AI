import { useState } from "react";
import { Loader2, MessageSquareWarning } from "lucide-react";
import { api } from "../api/client";
import type { MessageAnalysisResponse } from "../types/api";
import { ErrorBanner, RiskBadge } from "../components/RiskBadge";

export function MessageScannerPage() {
  const [message, setMessage] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<MessageAnalysisResponse | null>(null);

  const handleAnalyze = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!message.trim()) {
      setError("Please paste an SMS, email, or chat message to analyze.");
      return;
    }
    setLoading(true);
    setError(null);
    setResult(null);
    try {
      const res = await api.analyzeMessage(message);
      setResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Message analysis failed.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-6">
        <div className="flex items-center gap-2">
          <MessageSquareWarning className="h-5 w-5 text-amber-400" />
          <h2 className="text-lg font-bold text-slate-100">Message &amp; Smishing Scanner</h2>
        </div>
        <p className="mt-1 text-xs text-slate-400">
          Offline social-engineering cue extraction + hybrid TF-IDF/explainable ML classifier (POST /api/analyze/message).
        </p>

        <form onSubmit={handleAnalyze} className="mt-4 space-y-3">
          <textarea
            rows={5}
            value={message}
            onChange={(e) => setMessage(e.target.value)}
            placeholder="URGENT: Your SBI YONO account is suspended. Verify your OTP immediately at https://sbi-yono-kyc-update.xyz/login"
            className="w-full rounded-xl border border-slate-700 bg-slate-950 p-4 text-sm text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
          />
          <button
            type="submit"
            disabled={loading}
            className="inline-flex items-center gap-2 rounded-xl bg-cyan-500 px-5 py-2.5 text-sm font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-50 transition"
          >
            {loading && <Loader2 className="h-4 w-4 animate-spin" />}
            {loading ? "Analyzing..." : "Analyze Message"}
          </button>
        </form>
      </div>

      <ErrorBanner message={error} />

      {result && (
        <div className="space-y-5 rounded-2xl border border-slate-800 bg-slate-900/70 p-6">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-xs text-slate-400">Model Prediction:</span>
              <RiskBadge value={result.model_prediction || "inconclusive"} />
              {typeof result.phishing_probability === "number" && (
                <span className="rounded border border-slate-700 bg-slate-950 px-2.5 py-0.5 font-mono text-xs text-cyan-300">
                  P(phishing) = {result.phishing_probability.toFixed(4)}
                </span>
              )}
              {typeof result.model_confidence === "number" && (
                <span className="text-xs text-slate-400">
                  Confidence: {(result.model_confidence * 100).toFixed(1)}%
                </span>
              )}
            </div>
            <span className="font-mono text-xs text-slate-400">
              Model: {result.model_version}
            </span>
          </div>

          <div className="grid gap-3 sm:grid-cols-3">
            <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3 text-xs">
              <span className="text-slate-400">Urgency Detected:</span>{" "}
              <strong className={result.features.urgency_detected ? "text-amber-300" : "text-slate-200"}>
                {String(result.features.urgency_detected)}
              </strong>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3 text-xs">
              <span className="text-slate-400">Credential Request:</span>{" "}
              <strong
                className={
                  result.features.credential_request_detected ? "text-rose-300" : "text-slate-200"
                }
              >
                {String(result.features.credential_request_detected)}
              </strong>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3 text-xs">
              <span className="text-slate-400">Financial Request:</span>{" "}
              <strong
                className={
                  result.features.financial_request_detected ? "text-amber-300" : "text-slate-200"
                }
              >
                {String(result.features.financial_request_detected)}
              </strong>
            </div>
          </div>

          {result.features.embedded_urls.length > 0 && (
            <div>
              <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-1.5">
                Embedded URLs
              </h4>
              <ul className="space-y-1 text-xs font-mono text-cyan-300">
                {result.features.embedded_urls.map((u, idx) => (
                  <li key={idx}>{u}</li>
                ))}
              </ul>
            </div>
          )}

          <div>
            <h4 className="text-sm font-semibold text-slate-200 mb-2">
              Evidence ({result.evidence.length})
            </h4>
            {result.evidence.length === 0 ? (
              <p className="text-xs text-slate-400">No suspicious message indicators detected.</p>
            ) : (
              <ul className="space-y-2">
                {result.evidence.map((ev) => (
                  <li
                    key={ev.id}
                    className="rounded-xl border border-slate-800 bg-slate-950/70 p-3 text-xs"
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-slate-100">{ev.title}</span>
                      <RiskBadge value={ev.severity} />
                    </div>
                    <p className="mt-1 text-slate-300">{ev.description}</p>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
