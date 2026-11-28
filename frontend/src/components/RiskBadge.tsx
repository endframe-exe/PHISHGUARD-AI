import { AlertTriangle, CheckCircle2, HelpCircle, ShieldAlert } from "lucide-react";

interface RiskBadgeProps {
  value: string | null | undefined;
}

export function RiskBadge({ value }: RiskBadgeProps) {
  const norm = String(value || "inconclusive").toLowerCase();

  if (norm === "low" || norm === "safe" || norm === "low_risk_or_benign" || norm === "legitimate") {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/40 bg-emerald-500/10 px-2.5 py-0.5 text-xs font-semibold text-emerald-300">
        <CheckCircle2 className="h-3.5 w-3.5" />
        {value || "low"}
      </span>
    );
  }

  if (norm === "medium" || norm === "suspicious" || norm === "spam") {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full border border-amber-500/40 bg-amber-500/10 px-2.5 py-0.5 text-xs font-semibold text-amber-300">
        <AlertTriangle className="h-3.5 w-3.5" />
        {value}
      </span>
    );
  }

  if (
    norm === "high" ||
    norm === "critical" ||
    norm === "likely_phishing" ||
    norm === "phishing" ||
    norm === "malicious"
  ) {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full border border-rose-500/40 bg-rose-500/15 px-2.5 py-0.5 text-xs font-semibold text-rose-300">
        <ShieldAlert className="h-3.5 w-3.5" />
        {value}
      </span>
    );
  }

  return (
    <span className="inline-flex items-center gap-1.5 rounded-full border border-cyan-500/40 bg-cyan-500/10 px-2.5 py-0.5 text-xs font-semibold text-cyan-300">
      <HelpCircle className="h-3.5 w-3.5" />
      {value || "inconclusive"}
    </span>
  );
}

export function ErrorBanner({ message }: { message: string | null }) {
  if (!message) return null;
  return (
    <div className="rounded-xl border border-rose-500/40 bg-rose-950/50 px-4 py-3 text-sm text-rose-200 flex items-start gap-2.5">
      <ShieldAlert className="h-4 w-4 text-rose-400 shrink-0 mt-0.5" />
      <span>{message}</span>
    </div>
  );
}
