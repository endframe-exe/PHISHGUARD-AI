import { useState } from "react";
import { Loader2, QrCode, Upload } from "lucide-react";
import { api } from "../api/client";
import type { QrAnalysisResponse } from "../types/api";
import { PhishingDnaReportView } from "../components/PhishingDnaReportView";
import { ErrorBanner } from "../components/RiskBadge";

interface QrScannerPageProps {
  onOpenIncident: (incidentId: string) => void;
}

export function QrScannerPage({ onOpenIncident }: QrScannerPageProps) {
  const [file, setFile] = useState<File | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<QrAnalysisResponse | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!file) {
      setError("Select a PNG or JPG image containing a QR code.");
      return;
    }
    setLoading(true);
    setError(null);
    setResult(null);
    try {
      const res = await api.analyzeQr(file);
      setResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "QR analysis failed.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-6">
        <div className="flex items-center gap-2">
          <QrCode className="h-5 w-5 text-cyan-400" />
          <h2 className="text-lg font-bold text-slate-100">QR Code Scanner</h2>
        </div>
        <p className="mt-1 text-xs text-slate-400">
          Upload a PNG/JPG QR image (up to 5 MB). Decodes payload safely without visiting destinations (POST /api/analyze/qr).
        </p>

        <form onSubmit={handleSubmit} className="mt-4 flex flex-col gap-3 sm:flex-row sm:items-center">
          <label className="flex flex-1 cursor-pointer items-center gap-2 rounded-xl border border-dashed border-slate-700 bg-slate-950 px-4 py-2.5 text-sm text-slate-300 hover:border-cyan-500">
            <Upload className="h-4 w-4 text-cyan-400" />
            <span className="truncate">{file ? file.name : "Choose PNG/JPG QR image..."}</span>
            <input
              type="file"
              accept="image/png,image/jpeg"
              onChange={(e) => setFile(e.target.files?.[0] || null)}
              className="hidden"
            />
          </label>
          <button
            type="submit"
            disabled={loading}
            className="inline-flex items-center justify-center gap-2 rounded-xl bg-cyan-500 px-5 py-2.5 text-sm font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-50 transition"
          >
            {loading && <Loader2 className="h-4 w-4 animate-spin" />}
            {loading ? "Decoding..." : "Analyze QR"}
          </button>
        </form>
      </div>

      <ErrorBanner message={error} />

      {result && (
        <div className="space-y-6">
          <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5 text-xs">
            <div className="flex flex-wrap items-center gap-3 text-slate-400">
              <span>Format: <strong className="text-slate-200">{result.image_format}</strong></span>
              <span>Payload Type: <strong className="text-cyan-300">{result.payload_type}</strong></span>
            </div>
            <div className="mt-2 rounded-lg border border-slate-800 bg-slate-950 p-3 font-mono text-slate-200 break-all">
              {result.decoded_payload}
            </div>
          </div>
          <PhishingDnaReportView report={result.report} onOpenIncident={onOpenIncident} />
        </div>
      )}
    </div>
  );
}
