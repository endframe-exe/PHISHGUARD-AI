import type {
  DashboardSummary,
  HealthResponse,
  HistoryResponse,
  InvestigateRequest,
  MessageAnalysisResponse,
  PhishingDNAReport,
  QrAnalysisResponse,
  ScreenshotAnalysisResponse,
  UrlAnalysisResponse,
} from "../types/api";

export const API_BASE_URL: string = (
  (import.meta.env.VITE_API_BASE_URL as string | undefined) || "http://127.0.0.1:8000"
)
  .trim()
  .replace(/\/+$/, "");

async function parseErrorMessage(response: Response): Promise<string> {
  if (response.status === 429) {
    return "Rate limit exceeded (HTTP 429). Please wait briefly before retrying.";
  }
  const text = await response.text().catch(() => "");
  if (!text) {
    return `Backend request failed with HTTP ${response.status}.`;
  }
  try {
    const parsed = JSON.parse(text) as {
      detail?: string | Array<{ msg?: string; loc?: unknown[] }>;
    };
    if (typeof parsed.detail === "string") {
      return parsed.detail;
    }
    if (Array.isArray(parsed.detail) && parsed.detail[0]?.msg) {
      return parsed.detail[0].msg;
    }
  } catch {
    // Return raw text fallback below
  }
  return `HTTP ${response.status}: ${text}`;
}

async function requestJson<T>(path: string, init?: RequestInit): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`${API_BASE_URL}${path}`, init);
  } catch {
    throw new Error(
      `Unable to reach PhishGuard backend at ${API_BASE_URL}. Confirm FastAPI is running.`
    );
  }

  if (!response.ok) {
    throw new Error(await parseErrorMessage(response));
  }

  return (await response.json()) as T;
}

export const api = {
  getHealth: (): Promise<HealthResponse> =>
    requestJson<HealthResponse>("/api/health", { cache: "no-store" }),

  getDashboardSummary: (): Promise<DashboardSummary> =>
    requestJson<DashboardSummary>("/api/dashboard/summary"),

  getHistory: (limit = 25): Promise<HistoryResponse> =>
    requestJson<HistoryResponse>(`/api/history?limit=${limit}`),

  deleteHistoryItem: (scanId: string): Promise<{ deleted: boolean; scan_id: string }> =>
    requestJson(`/api/history/${encodeURIComponent(scanId)}`, {
      method: "DELETE",
    }),

  analyzeUrl: (url: string): Promise<UrlAnalysisResponse> =>
    requestJson<UrlAnalysisResponse>("/api/analyze/url", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
    }),

  analyzeMessage: (message: string): Promise<MessageAnalysisResponse> =>
    requestJson<MessageAnalysisResponse>("/api/analyze/message", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ message }),
    }),

  analyzeQr: (file: File): Promise<QrAnalysisResponse> => {
    const form = new FormData();
    form.append("file", file);
    return requestJson<QrAnalysisResponse>("/api/analyze/qr", {
      method: "POST",
      body: form,
    });
  },

  analyzeScreenshot: (file: File): Promise<ScreenshotAnalysisResponse> => {
    const form = new FormData();
    form.append("file", file);
    return requestJson<ScreenshotAnalysisResponse>("/api/analyze/screenshot", {
      method: "POST",
      body: form,
    });
  },

  investigate: (payload: InvestigateRequest): Promise<PhishingDNAReport> =>
    requestJson<PhishingDNAReport>("/api/investigate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),

  getIncident: (incidentId: string): Promise<PhishingDNAReport> =>
    requestJson<PhishingDNAReport>(`/api/incidents/${encodeURIComponent(incidentId)}`),

  getReportPdfUrl: (incidentId: string): string =>
    `${API_BASE_URL}/api/reports/${encodeURIComponent(incidentId)}/pdf`,

  downloadReportPdf: async (incidentId: string): Promise<void> => {
    const url = `${API_BASE_URL}/api/reports/${encodeURIComponent(incidentId)}/pdf`;
    let response: Response;
    try {
      response = await fetch(url);
    } catch {
      throw new Error(`Unable to reach backend to download PDF from ${API_BASE_URL}.`);
    }
    if (!response.ok) {
      throw new Error(await parseErrorMessage(response));
    }
    const blob = await response.blob();
    const blobUrl = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = blobUrl;
    link.download = `${incidentId}_phishing_dna.pdf`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(blobUrl);
  },
};
