import { useEffect, useState } from "react";
import { FileSearch, Loader2 } from "lucide-react";
import { api } from "../api/client";
import type { PhishingDNAReport } from "../types/api";
import { PhishingDnaReportView } from "../components/PhishingDnaReportView";
import { ErrorBanner } from "../components/RiskBadge";

interface InvestigatePageProps {
  initialUrl?: string;
  onOpenIncident: (incidentId: string) => void;
}

export function InvestigatePage({ initialUrl = "", onOpenIncident }: InvestigatePageProps) {
  const [url, setUrl] = useState(initialUrl);
  const [message, setMessage] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<PhishingDNAReport | null>(null);

  useEffect(() => {
    if (initialUrl) {
      setUrl(initialUrl);
    }
  }, [initialUrl]);

  const handleInvestigate = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleanUrl = url.trim();
    const cleanMsg = message.trim();
    if (!cleanUrl && !cleanMsg) {
      setError("Provide at least a URL or a message to run a PhishingDNA investigation.");
      return;
    }

    setLoading(true);
    setError(null);
    setReport(null);
    try {
      const res = await api.investigate({
        ...(cleanUrl ? { url: cleanUrl } : {}),
        ...(cleanMsg ? { message: cleanMsg } : {}),
      });
      setReport(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Investigation failed.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-6">
        <div className="flex items-center gap-2">
          <FileSearch className="h-5 w-5 text-cyan-400" />
          <h2 className="text-lg font-bold text-slate-100">
            PhishingDNA Unified Investigation
          </h2>
        </div>
        <p className="mt-1 text-xs text-slate-400">
          Correlates URL static analysis, hybrid ML classifiers, brand impersonation, passive OSINT (RDAP/DNS/crt.sh/URLhaus/VirusTotal), AttackGraph, and Gemini explanation (POST /api/investigate).
        </p>

        <form onSubmit={handleInvestigate} className="mt-4 space-y-4">
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1">
              Target URL (optional if message includes URL)
            </label>
            <input
              type="text"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="https://sbi-yono-kyc-update.xyz/login"
              className="w-full rounded-xl border border-slate-700 bg-slate-950 px-4 py-2.5 text-sm text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
            />
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1">
              Message / SMS / Email Content (optional if URL provided)
            </label>
            <textarea
              rows={4}
              value={message}
              onChange={(e) => setMessage(e.target.value)}
              placeholder="URGENT: Your SBI YONO account is suspended. Verify your KYC and OTP immediately at https://sbi-yono-kyc-update.xyz/login"
              className="w-full rounded-xl border border-slate-700 bg-slate-950 p-4 text-sm text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
            />
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <button
              type="submit"
              disabled={loading}
              className="inline-flex items-center gap-2 rounded-xl bg-cyan-500 px-5 py-2.5 text-sm font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-50 transition"
            >
              {loading && <Loader2 className="h-4 w-4 animate-spin" />}
              {loading ? "Investigating..." : "Run Full Investigation"}
            </button>

            <button
              type="button"
              onClick={() => {
                setUrl("https://sbi-yono-kyc-update.xyz/login");
                setMessage(
                  "URGENT: Your SBI YONO account is suspended. Verify your KYC and OTP immediately at https://sbi-yono-kyc-update.xyz/login"
                );
              }}
              className="rounded-xl border border-slate-700 bg-slate-800 px-3.5 py-2 text-xs font-medium text-slate-300 hover:border-cyan-500/60 hover:text-cyan-300 transition"
            >
              Load Phishing Demo
            </button>

            <button
              type="button"
              onClick={() => {
                setUrl("https://docs.python.org/3/library/json.html");
                setMessage(
                  "Hi team, please review the official docs at https://docs.python.org/3/library/json.html"
                );
              }}
              className="rounded-xl border border-slate-700 bg-slate-800 px-3.5 py-2 text-xs font-medium text-slate-300 hover:border-emerald-500/60 hover:text-emerald-300 transition"
            >
              Load Legitimate Demo
            </button>
          </div>
        </form>
      </div>

      <ErrorBanner message={error} />

      {report && <PhishingDnaReportView report={report} onOpenIncident={onOpenIncident} />}
    </div>
  );
}
