import { useState } from "react";
import { Camera, Loader2, Upload } from "lucide-react";
import { api } from "../api/client";
import type { ScreenshotAnalysisResponse } from "../types/api";
import { PhishingDnaReportView } from "../components/PhishingDnaReportView";
import { ErrorBanner } from "../components/RiskBadge";

interface ScreenshotScannerPageProps {
  onOpenIncident: (incidentId: string) => void;
}

export function ScreenshotScannerPage({ onOpenIncident }: ScreenshotScannerPageProps) {
  const [file, setFile] = useState<File | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<ScreenshotAnalysisResponse | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!file) {
      setError("Select a PNG or JPG screenshot image.");
      return;
    }
    setLoading(true);
    setError(null);
    setResult(null);
    try {
      const res = await api.analyzeScreenshot(file);
      setResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Screenshot analysis failed.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-6">
        <div className="flex items-center gap-2">
          <Camera className="h-5 w-5 text-blue-400" />
          <h2 className="text-lg font-bold text-slate-100">Screenshot OCR &amp; Visual Hash</h2>
        </div>
        <p className="mt-1 text-xs text-slate-400">
          Upload a PNG/JPG screenshot (up to 5 MB) for Tesseract OCR text/URL extraction and perceptual hash similarity (POST /api/analyze/screenshot).
        </p>

        <form onSubmit={handleSubmit} className="mt-4 flex flex-col gap-3 sm:flex-row sm:items-center">
          <label className="flex flex-1 cursor-pointer items-center gap-2 rounded-xl border border-dashed border-slate-700 bg-slate-950 px-4 py-2.5 text-sm text-slate-300 hover:border-cyan-500">
            <Upload className="h-4 w-4 text-blue-400" />
            <span className="truncate">{file ? file.name : "Choose PNG/JPG screenshot..."}</span>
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
            {loading ? "Inspecting..." : "Analyze Screenshot"}
          </button>
        </form>
      </div>

      <ErrorBanner message={error} />

      {result && (
        <div className="space-y-6">
          <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5 text-xs space-y-2">
            <div className="flex flex-wrap items-center gap-4 text-slate-400">
              <span>Format: <strong className="text-slate-200">{result.image_format}</strong></span>
              <span>OCR Status: <strong className="text-cyan-300">{result.ocr_status}</strong></span>
              <span>pHash: <strong className="font-mono text-slate-300">{result.phash_hex}</strong></span>
            </div>
            {result.extracted_urls.length > 0 && (
              <div>
                <div className="text-slate-400 mb-1">Extracted URLs:</div>
                <ul className="font-mono text-cyan-300 space-y-0.5">
                  {result.extracted_urls.map((u, idx) => (
                    <li key={idx}>{u}</li>
                  ))}
                </ul>
              </div>
            )}
          </div>
          <PhishingDnaReportView report={result.report} onOpenIncident={onOpenIncident} />
        </div>
      )}
    </div>
  );
}
