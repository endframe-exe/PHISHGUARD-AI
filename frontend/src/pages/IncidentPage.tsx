import { useEffect, useState } from "react";
import { FileText, Loader2, Search } from "lucide-react";
import { api } from "../api/client";
import type { PhishingDNAReport } from "../types/api";
import { PhishingDnaReportView } from "../components/PhishingDnaReportView";
import { ErrorBanner } from "../components/RiskBadge";

interface IncidentPageProps {
  incidentId: string;
}

export function IncidentPage({ incidentId }: IncidentPageProps) {
  const [lookupId, setLookupId] = useState(incidentId);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<PhishingDNAReport | null>(null);

  const fetchIncident = async (id: string) => {
    const trimmed = id.trim();
    if (!trimmed) return;
    setLoading(true);
    setError(null);
    setReport(null);
    try {
      const res = await api.getIncident(trimmed);
      setReport(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load incident.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    setLookupId(incidentId);
    if (incidentId) {
      void fetchIncident(incidentId);
    }
  }, [incidentId]);

  const handleSearch = (e: React.FormEvent) => {
    e.preventDefault();
    void fetchIncident(lookupId);
  };

  return (
    <div className="space-y-6">
      <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-6">
        <div className="flex items-center gap-2">
          <FileText className="h-5 w-5 text-cyan-400" />
          <h2 className="text-lg font-bold text-slate-100">Incident Report &amp; PDF Export</h2>
        </div>
        <p className="mt-1 text-xs text-slate-400">
          Retrieve a saved PhishingDNAReport by Incident ID (GET /api/incidents/&#123;id&#125;) and export as PDF (GET /api/reports/&#123;id&#125;/pdf).
        </p>

        <form onSubmit={handleSearch} className="mt-4 flex flex-col gap-3 sm:flex-row">
          <input
            type="text"
            value={lookupId}
            onChange={(e) => setLookupId(e.target.value)}
            placeholder="inc_..."
            className="flex-1 rounded-xl border border-slate-700 bg-slate-950 px-4 py-2.5 font-mono text-sm text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
          />
          <button
            type="submit"
            disabled={loading}
            className="inline-flex items-center justify-center gap-2 rounded-xl bg-cyan-500 px-5 py-2.5 text-sm font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-50 transition"
          >
            {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : <Search className="h-4 w-4" />}
            {loading ? "Loading..." : "Fetch Incident"}
          </button>
        </form>
      </div>

      <ErrorBanner message={error} />

      {!loading && !report && !error && (
        <div className="rounded-2xl border border-slate-800 bg-slate-900/50 p-6 text-sm text-slate-400">
          Enter an Incident ID or open a report from Dashboard or History.
        </div>
      )}

      {report && <PhishingDnaReportView report={report} />}
    </div>
  );
}
