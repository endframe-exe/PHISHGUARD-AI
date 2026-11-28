import { useEffect, useState } from "react";
import {
  Activity,
  ArrowRight,
  Camera,
  FileSearch,
  Link2,
  MessageSquareWarning,
  QrCode,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { api } from "../api/client";
import type { DashboardSummary, HistoryItem } from "../types/api";
import { ErrorBanner, RiskBadge } from "../components/RiskBadge";

export type NavTab =
  | "dashboard"
  | "url"
  | "message"
  | "qr"
  | "screenshot"
  | "investigate"
  | "incident"
  | "history";

interface DashboardPageProps {
  onNavigate: (tab: NavTab, params?: { incidentId?: string }) => void;
}

export function DashboardPage({ onNavigate }: DashboardPageProps) {
  const [health, setHealth] = useState<"checking" | "online" | "offline">("checking");
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [history, setHistory] = useState<HistoryItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadDashboard = async () => {
    setLoading(true);
    setError(null);
    setHealth("checking");

    try {
      const hRes = await api.getHealth();
      const normalized = String(hRes.status || "").trim().toLowerCase();
      setHealth(normalized === "healthy" || normalized === "ok" ? "online" : "offline");
    } catch (err) {
      setHealth("offline");
      setError(err instanceof Error ? err.message : "Failed to reach backend health endpoint.");
      setLoading(false);
      return;
    }

    try {
      const [sumRes, histRes] = await Promise.all([
        api.getDashboardSummary(),
        api.getHistory(8),
      ]);
      setSummary(sumRes);
      setHistory(histRes.items);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load dashboard summary.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadDashboard();
  }, []);

  return (
    <div className="space-y-6">
      {/* Header Banner */}
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-2xl border border-slate-800 bg-gradient-to-r from-slate-900 via-slate-900 to-cyan-950/30 p-6">
        <div>
          <div className="inline-flex items-center gap-2 rounded-full border border-cyan-500/30 bg-cyan-500/10 px-3 py-1 text-xs font-semibold text-cyan-300">
            <Activity className="h-3.5 w-3.5" />
            PhishingDNA SOC Operations
          </div>
          <h2 className="mt-2 text-2xl font-bold tracking-tight text-slate-100">
            Threat Intelligence Overview
          </h2>
          <p className="mt-1 text-sm text-slate-400">
            Unified static URL, hybrid ML, passive OSINT, QR, and OCR threat investigation.
          </p>
        </div>

        <div className="flex items-center gap-3">
          <div
            className={`inline-flex items-center gap-2 rounded-xl border px-3.5 py-2 text-xs font-semibold ${
              health === "online"
                ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                : health === "offline"
                  ? "border-rose-500/40 bg-rose-500/10 text-rose-300"
                  : "border-slate-700 bg-slate-800 text-slate-300"
            }`}
          >
            <span
              className={`h-2 w-2 rounded-full ${
                health === "online"
                  ? "bg-emerald-400 animate-pulse"
                  : health === "offline"
                    ? "bg-rose-400"
                    : "bg-slate-400"
              }`}
            />
            Backend: {health.toUpperCase()}
          </div>
          <button
            type="button"
            onClick={() => void loadDashboard()}
            disabled={loading}
            className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-800 px-3.5 py-2 text-xs font-medium text-slate-200 hover:border-cyan-500/60 hover:text-cyan-300 disabled:opacity-50 transition"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            Refresh
          </button>
        </div>
      </div>

      <ErrorBanner message={error} />

      {/* Summary Stats */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
          <div className="text-xs text-slate-400">Total Scans</div>
          <div className="mt-2 text-3xl font-bold text-slate-100 tabular-nums">
            {loading ? "—" : (summary?.total_scans ?? 0)}
          </div>
        </div>
        <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
          <div className="text-xs text-slate-400">Threats Detected</div>
          <div className="mt-2 flex items-center gap-2 text-3xl font-bold text-rose-400 tabular-nums">
            <ShieldAlert className="h-6 w-6" />
            {loading ? "—" : (summary?.threats_detected ?? 0)}
          </div>
        </div>
        <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
          <div className="text-xs text-slate-400">Low Risk Scans</div>
          <div className="mt-2 flex items-center gap-2 text-3xl font-bold text-emerald-400 tabular-nums">
            <ShieldCheck className="h-6 w-6" />
            {loading ? "—" : (summary?.risk_distribution.low ?? 0)}
          </div>
        </div>
        <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
          <div className="text-xs text-slate-400">Medium / High / Critical</div>
          <div className="mt-2 text-lg font-semibold text-slate-200 tabular-nums">
            {loading
              ? "—"
              : `${summary?.risk_distribution.medium ?? 0} / ${summary?.risk_distribution.high ?? 0} / ${summary?.risk_distribution.critical ?? 0}`}
          </div>
        </div>
      </div>

      {/* Quick Scan Actions */}
      <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
        <h3 className="text-sm font-semibold text-slate-200 mb-3">Quick Scan Actions</h3>
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
          <button
            type="button"
            onClick={() => onNavigate("investigate")}
            className="flex items-center justify-between rounded-xl border border-cyan-500/40 bg-cyan-500/10 px-4 py-3 text-left text-xs font-semibold text-cyan-200 hover:bg-cyan-500/20 transition"
          >
            <span className="flex items-center gap-2">
              <FileSearch className="h-4 w-4 text-cyan-400" />
              Full Investigation
            </span>
            <ArrowRight className="h-3.5 w-3.5" />
          </button>
          <button
            type="button"
            onClick={() => onNavigate("url")}
            className="flex items-center justify-between rounded-xl border border-slate-700 bg-slate-950/70 px-4 py-3 text-left text-xs font-semibold text-slate-200 hover:border-blue-500/60 transition"
          >
            <span className="flex items-center gap-2">
              <Link2 className="h-4 w-4 text-blue-400" />
              URL Scanner
            </span>
            <ArrowRight className="h-3.5 w-3.5" />
          </button>
          <button
            type="button"
            onClick={() => onNavigate("message")}
            className="flex items-center justify-between rounded-xl border border-slate-700 bg-slate-950/70 px-4 py-3 text-left text-xs font-semibold text-slate-200 hover:border-blue-500/60 transition"
          >
            <span className="flex items-center gap-2">
              <MessageSquareWarning className="h-4 w-4 text-amber-400" />
              Message Scanner
            </span>
            <ArrowRight className="h-3.5 w-3.5" />
          </button>
          <button
            type="button"
            onClick={() => onNavigate("qr")}
            className="flex items-center justify-between rounded-xl border border-slate-700 bg-slate-950/70 px-4 py-3 text-left text-xs font-semibold text-slate-200 hover:border-blue-500/60 transition"
          >
            <span className="flex items-center gap-2">
              <QrCode className="h-4 w-4 text-cyan-400" />
              QR Scanner
            </span>
            <ArrowRight className="h-3.5 w-3.5" />
          </button>
          <button
            type="button"
            onClick={() => onNavigate("screenshot")}
            className="flex items-center justify-between rounded-xl border border-slate-700 bg-slate-950/70 px-4 py-3 text-left text-xs font-semibold text-slate-200 hover:border-blue-500/60 transition"
          >
            <span className="flex items-center gap-2">
              <Camera className="h-4 w-4 text-blue-400" />
              Screenshot OCR
            </span>
            <ArrowRight className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>

      {/* Recent Investigations */}
      <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
        <div className="flex items-center justify-between mb-4">
          <h3 className="text-sm font-semibold text-slate-200">Recent Investigations</h3>
          <button
            type="button"
            onClick={() => onNavigate("history")}
            className="text-xs font-medium text-cyan-400 hover:text-cyan-300"
          >
            View all history
          </button>
        </div>

        {loading ? (
          <p className="text-sm text-slate-400">Loading recent scans...</p>
        ) : history.length === 0 ? (
          <p className="text-sm text-slate-400">
            No investigations recorded yet. Launch a Full Investigation or URL Scan to begin.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400">
                  <th className="py-2 pr-4">Incident ID</th>
                  <th className="py-2 pr-4">Channel</th>
                  <th className="py-2 pr-4">Risk</th>
                  <th className="py-2 pr-4">Classification</th>
                  <th className="py-2 pr-4">Created</th>
                  <th className="py-2 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {history.map((item) => (
                  <tr key={item.scan_id} className="hover:bg-slate-800/30">
                    <td className="py-2.5 pr-4 font-mono text-cyan-300">
                      {item.incident_id || item.scan_id}
                    </td>
                    <td className="py-2.5 pr-4 text-slate-300">{item.source_channel}</td>
                    <td className="py-2.5 pr-4 font-semibold text-slate-100">
                      {item.risk_score !== null ? `${item.risk_score}/100` : "N/A"}{" "}
                      <RiskBadge value={item.severity} />
                    </td>
                    <td className="py-2.5 pr-4 text-slate-300">
                      {item.threat_classification || "unclassified"}
                    </td>
                    <td className="py-2.5 pr-4 text-slate-400">{item.created_at}</td>
                    <td className="py-2.5 text-right">
                      {item.incident_id && (
                        <button
                          type="button"
                          onClick={() =>
                            onNavigate("incident", { incidentId: item.incident_id || undefined })
                          }
                          className="rounded-lg border border-slate-700 bg-slate-800 px-2.5 py-1 text-[11px] font-medium text-cyan-300 hover:border-cyan-500"
                        >
                          Open Report
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
