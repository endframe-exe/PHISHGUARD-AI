import { useEffect, useState } from "react";
import { History, RefreshCw, Trash2 } from "lucide-react";
import { api } from "../api/client";
import type { HistoryItem } from "../types/api";
import { ErrorBanner, RiskBadge } from "../components/RiskBadge";

interface HistoryPageProps {
  onOpenIncident: (incidentId: string) => void;
}

export function HistoryPage({ onOpenIncident }: HistoryPageProps) {
  const [items, setItems] = useState<HistoryItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [deletingId, setDeletingId] = useState<string | null>(null);

  const loadHistory = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.getHistory(50);
      setItems(res.items);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load scan history.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadHistory();
  }, []);

  const handleDelete = async (scanId: string) => {
    if (!window.confirm(`Delete scan record ${scanId}?`)) {
      return;
    }
    setDeletingId(scanId);
    setError(null);
    try {
      await api.deleteHistoryItem(scanId);
      setItems((prev) => prev.filter((item) => item.scan_id !== scanId));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to delete scan record.");
    } finally {
      setDeletingId(null);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-2xl border border-slate-800 bg-slate-900/70 p-6">
        <div>
          <div className="flex items-center gap-2">
            <History className="h-5 w-5 text-cyan-400" />
            <h2 className="text-lg font-bold text-slate-100">Scan &amp; Incident History</h2>
          </div>
          <p className="mt-1 text-xs text-slate-400">
            Persisted investigation records (GET /api/history, DELETE /api/history/&#123;scan_id&#125;).
          </p>
        </div>

        <button
          type="button"
          onClick={() => void loadHistory()}
          disabled={loading}
          className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-800 px-3.5 py-2 text-xs font-medium text-slate-200 hover:border-cyan-500/60 hover:text-cyan-300 disabled:opacity-50 transition"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
          Refresh
        </button>
      </div>

      <ErrorBanner message={error} />

      <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
        {loading ? (
          <p className="text-sm text-slate-400">Loading history...</p>
        ) : items.length === 0 ? (
          <p className="text-sm text-slate-400">No scan records found.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400">
                  <th className="py-2 pr-4">Scan ID</th>
                  <th className="py-2 pr-4">Incident ID</th>
                  <th className="py-2 pr-4">Risk</th>
                  <th className="py-2 pr-4">Classification</th>
                  <th className="py-2 pr-4">Created</th>
                  <th className="py-2 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {items.map((item) => (
                  <tr key={item.scan_id} className="hover:bg-slate-800/30">
                    <td className="py-2.5 pr-4 font-mono text-slate-300">{item.scan_id}</td>
                    <td className="py-2.5 pr-4 font-mono text-cyan-300">
                      {item.incident_id || "—"}
                    </td>
                    <td className="py-2.5 pr-4">
                      {item.risk_score !== null ? `${item.risk_score}/100 ` : ""}
                      <RiskBadge value={item.severity} />
                    </td>
                    <td className="py-2.5 pr-4 text-slate-300">
                      {item.threat_classification || "unclassified"}
                    </td>
                    <td className="py-2.5 pr-4 text-slate-400">{item.created_at}</td>
                    <td className="py-2.5 text-right">
                      <div className="inline-flex items-center gap-2">
                        {item.incident_id && (
                          <button
                            type="button"
                            onClick={() => onOpenIncident(item.incident_id || "")}
                            className="rounded-lg border border-slate-700 bg-slate-800 px-2.5 py-1 text-[11px] font-medium text-cyan-300 hover:border-cyan-500"
                          >
                            View
                          </button>
                        )}
                        <button
                          type="button"
                          disabled={deletingId === item.scan_id}
                          onClick={() => void handleDelete(item.scan_id)}
                          className="inline-flex items-center gap-1 rounded-lg border border-rose-500/40 bg-rose-500/10 px-2.5 py-1 text-[11px] font-medium text-rose-300 hover:bg-rose-500/20 disabled:opacity-50"
                        >
                          <Trash2 className="h-3 w-3" />
                          Delete
                        </button>
                      </div>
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
