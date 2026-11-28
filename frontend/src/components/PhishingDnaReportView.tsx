import { useState } from "react";
import {
  AlertCircle,
  Download,
  ExternalLink,
  GitBranch,
  Globe,
  Info,
  Shield,
  Target,
} from "lucide-react";
import { api } from "../api/client";
import type { PhishingDNAReport } from "../types/api";
import { ErrorBanner, RiskBadge } from "./RiskBadge";

interface PhishingDnaReportViewProps {
  report: PhishingDNAReport;
  onOpenIncident?: (incidentId: string) => void;
}

export function PhishingDnaReportView({
  report,
  onOpenIncident,
}: PhishingDnaReportViewProps) {
  const [pdfError, setPdfError] = useState<string | null>(null);
  const [downloading, setDownloading] = useState(false);

  const handleDownloadPdf = async () => {
    setPdfError(null);
    setDownloading(true);
    try {
      await api.downloadReportPdf(report.incident_id);
    } catch (err) {
      setPdfError(err instanceof Error ? err.message : "Failed to download PDF report.");
    } finally {
      setDownloading(false);
    }
  };

  const scoreColor =
    report.risk_score >= 70
      ? "text-rose-400"
      : report.risk_score >= 30
        ? "text-amber-400"
        : "text-emerald-400";

  return (
    <div className="space-y-6">
      <ErrorBanner message={pdfError} />

      {/* Top Risk & Classification Summary */}
      <div className="rounded-2xl border border-slate-800 bg-slate-900/80 p-6 shadow-xl">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-2 max-w-2xl">
            <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
              <span className="font-mono text-cyan-400">{report.incident_id}</span>
              <span>•</span>
              <RiskBadge value={report.severity} />
              <RiskBadge value={report.threat_classification} />
              {report.suspected_brand && (
                <span className="rounded-full border border-blue-500/40 bg-blue-500/10 px-2.5 py-0.5 font-semibold text-blue-300">
                  Brand: {report.suspected_brand}
                </span>
              )}
            </div>
            <h3 className="text-lg font-semibold text-slate-100">
              {report.explanation.headline}
            </h3>
            <p className="text-sm leading-relaxed text-slate-300">
              {report.explanation.narrative}
            </p>
          </div>

          <div className="flex flex-col items-end gap-3">
            <div className="rounded-xl border border-slate-800 bg-slate-950/80 px-5 py-3 text-right">
              <div className="text-[11px] uppercase tracking-wider text-slate-400">
                Unified Risk Score
              </div>
              <div className={`text-3xl font-bold tabular-nums ${scoreColor}`}>
                {report.risk_score}
                <span className="text-sm font-normal text-slate-500">/100</span>
              </div>
            </div>
            <div className="flex flex-wrap gap-2">
              {onOpenIncident && (
                <button
                  type="button"
                  onClick={() => onOpenIncident(report.incident_id)}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-cyan-500/60 hover:text-cyan-300 transition"
                >
                  <ExternalLink className="h-3.5 w-3.5" />
                  Incident View
                </button>
              )}
              <button
                type="button"
                disabled={downloading}
                onClick={handleDownloadPdf}
                className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-50 transition"
              >
                <Download className="h-3.5 w-3.5" />
                {downloading ? "Downloading..." : "Download PDF"}
              </button>
            </div>
          </div>
        </div>

        {/* Separated Metrics Row */}
        <div className="mt-5 grid grid-cols-2 gap-3 border-t border-slate-800 pt-4 sm:grid-cols-4">
          <div className="rounded-lg bg-slate-950/60 p-3">
            <div className="text-[11px] text-slate-400">Confidence</div>
            <div className="mt-0.5 text-sm font-semibold text-slate-100">
              {report.confidence_level.toUpperCase()} ({report.confidence_score.toFixed(2)})
            </div>
          </div>
          <div className="rounded-lg bg-slate-950/60 p-3">
            <div className="text-[11px] text-slate-400">Evidence Quality</div>
            <div className="mt-0.5 text-sm font-semibold text-cyan-300">
              {report.evidence_quality.toUpperCase()}
            </div>
          </div>
          <div className="rounded-lg bg-slate-950/60 p-3">
            <div className="text-[11px] text-slate-400">External Reputation</div>
            <div className="mt-0.5 text-sm font-semibold text-slate-200">
              {report.external_reputation_status}
            </div>
          </div>
          <div className="rounded-lg bg-slate-950/60 p-3">
            <div className="text-[11px] text-slate-400">Explanation Mode</div>
            <div className="mt-0.5 text-sm font-semibold text-slate-200">
              {report.explanation.generation_mode}
            </div>
          </div>
        </div>

        {Object.keys(report.model_probabilities || {}).length > 0 && (
          <div className="mt-3 flex flex-wrap items-center gap-2 text-xs text-slate-400">
            <span className="font-medium text-slate-300">ML Probabilities (supporting only):</span>
            {Object.entries(report.model_probabilities).map(([key, val]) => (
              <span
                key={key}
                className="rounded border border-slate-800 bg-slate-950 px-2 py-0.5 font-mono text-slate-300"
              >
                {key}: {typeof val === "number" ? val.toFixed(3) : "unavailable"}
              </span>
            ))}
          </div>
        )}
      </div>

      {/* Attacker Intent Hypothesis */}
      <div className="rounded-2xl border border-amber-500/30 bg-amber-950/15 p-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Target className="h-4 w-4 text-amber-400" />
            <h4 className="text-sm font-semibold text-amber-200">
              Attacker Intent Hypothesis:{" "}
              <span className="font-mono text-amber-300">
                {report.attacker_intent.primary_objective}
              </span>
            </h4>
          </div>
          <span className="rounded-full border border-amber-500/40 bg-amber-500/10 px-2.5 py-0.5 text-[11px] font-semibold uppercase tracking-wide text-amber-300">
            Hypothesis — Not Proof ({report.attacker_intent.label})
          </span>
        </div>
        <p className="mt-2 text-xs text-amber-100/80">{report.attacker_intent.disclaimer}</p>
      </div>

      {/* Evidence + OSINT Grid */}
      <div className="grid gap-6 lg:grid-cols-2">
        <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
          <div className="flex items-center gap-2 mb-3">
            <Shield className="h-4 w-4 text-cyan-400" />
            <h4 className="text-sm font-semibold text-slate-100">
              Evidence Indicators ({report.evidence.length})
            </h4>
          </div>
          {report.evidence.length === 0 ? (
            <p className="text-sm text-slate-400">No suspicious indicators observed.</p>
          ) : (
            <ul className="space-y-2.5">
              {report.evidence.map((ev) => (
                <li
                  key={ev.id}
                  className="rounded-xl border border-slate-800 bg-slate-950/70 p-3 text-xs"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-cyan-300">
                      {ev.source} / {ev.category}
                    </span>
                    <span className="font-mono text-slate-400">
                      w={ev.weight.toFixed(2)}
                    </span>
                  </div>
                  <p className="mt-1 text-slate-300 leading-relaxed">{ev.detail}</p>
                </li>
              ))}
            </ul>
          )}
        </div>

        <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
          <div className="flex items-center gap-2 mb-3">
            <Globe className="h-4 w-4 text-blue-400" />
            <h4 className="text-sm font-semibold text-slate-100">
              Passive OSINT Findings ({report.osint_findings.length})
            </h4>
          </div>
          {report.osint_findings.length === 0 ? (
            <p className="text-sm text-slate-400">
              No external OSINT observations recorded for this target.
            </p>
          ) : (
            <ul className="space-y-2.5">
              {report.osint_findings.map((obs, idx) => (
                <li
                  key={`${obs.provider}-${idx}`}
                  className="rounded-xl border border-slate-800 bg-slate-950/70 p-3 text-xs"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold uppercase text-blue-300">
                      {obs.provider}
                    </span>
                    <RiskBadge value={obs.status} />
                  </div>
                  <div className="mt-1 font-mono text-[11px] text-slate-400 truncate">
                    {obs.indicator}
                  </div>
                  {obs.value !== null && obs.value !== undefined && (
                    <pre className="mt-1.5 overflow-x-auto rounded bg-slate-900 p-2 text-[11px] text-slate-300">
                      {JSON.stringify(obs.value, null, 2)}
                    </pre>
                  )}
                  {obs.limitations.length > 0 && (
                    <p className="mt-1 text-[11px] text-amber-300/80">
                      {obs.limitations.join(" ")}
                    </p>
                  )}
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>

      {/* Attack Graph */}
      <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
        <div className="flex items-center justify-between gap-2 mb-4">
          <div className="flex items-center gap-2">
            <GitBranch className="h-4 w-4 text-cyan-400" />
            <h4 className="text-sm font-semibold text-slate-100">
              PhishingDNA Attack Graph
            </h4>
          </div>
          <span className="text-xs text-slate-400">
            {report.attack_graph.nodes.length} nodes • {report.attack_graph.edges.length} edges
          </span>
        </div>
        <div className="grid gap-4 md:grid-cols-2">
          <div>
            <div className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
              Nodes
            </div>
            <div className="space-y-2">
              {report.attack_graph.nodes.map((node) => (
                <div
                  key={node.id}
                  className="rounded-lg border border-slate-800 bg-slate-950/70 px-3 py-2 text-xs"
                >
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-slate-200">{node.label}</span>
                    <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-cyan-300">
                      {node.type}
                    </span>
                  </div>
                  <div className="mt-1 text-[11px] text-slate-500 font-mono">
                    {node.id} • evidence: {node.evidence_ids.length}
                  </div>
                </div>
              ))}
            </div>
          </div>
          <div>
            <div className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
              Directed Edges
            </div>
            {report.attack_graph.edges.length === 0 ? (
              <p className="text-xs text-slate-400">No correlated edges.</p>
            ) : (
              <div className="space-y-2">
                {report.attack_graph.edges.map((edge) => (
                  <div
                    key={edge.id}
                    className="rounded-lg border border-slate-800 bg-slate-950/70 px-3 py-2 text-xs"
                  >
                    <div className="font-mono text-[11px] text-slate-200">
                      {edge.source}{" "}
                      <span className="text-cyan-400">--[{edge.relation}]--&gt;</span>{" "}
                      {edge.target}
                    </div>
                    <div className="mt-1 text-[11px] text-slate-500 font-mono">
                      evidence_ids: {edge.evidence_ids.join(", ") || "none"}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Recommendations & Limitations */}
      <div className="grid gap-6 md:grid-cols-2">
        <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
          <div className="flex items-center gap-2 mb-3">
            <Info className="h-4 w-4 text-emerald-400" />
            <h4 className="text-sm font-semibold text-slate-100">Recommended Actions</h4>
          </div>
          <ul className="space-y-1.5 text-xs text-slate-300 list-disc pl-4">
            {report.recommended_actions.map((act, idx) => (
              <li key={idx}>{act}</li>
            ))}
          </ul>
        </div>
        <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
          <div className="flex items-center gap-2 mb-3">
            <AlertCircle className="h-4 w-4 text-amber-400" />
            <h4 className="text-sm font-semibold text-slate-100">Assessment Limitations</h4>
          </div>
          <ul className="space-y-1.5 text-xs text-slate-400 list-disc pl-4">
            {report.limitations.map((lim, idx) => (
              <li key={idx}>{lim}</li>
            ))}
          </ul>
          {report.source_provenance.length > 0 && (
            <div className="mt-3 border-t border-slate-800 pt-2 text-[11px] text-slate-500">
              Provenance: {report.source_provenance.join(", ")}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
