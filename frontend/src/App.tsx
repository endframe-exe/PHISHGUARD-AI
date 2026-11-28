import { useState } from "react";
import {
  Camera,
  FileSearch,
  FileText,
  History,
  LayoutDashboard,
  Link2,
  MessageSquareWarning,
  QrCode,
  ShieldCheck,
} from "lucide-react";
import { DashboardPage, type NavTab } from "./pages/DashboardPage";
import { HistoryPage } from "./pages/HistoryPage";
import { IncidentPage } from "./pages/IncidentPage";
import { InvestigatePage } from "./pages/InvestigatePage";
import { MessageScannerPage } from "./pages/MessageScannerPage";
import { QrScannerPage } from "./pages/QrScannerPage";
import { ScreenshotScannerPage } from "./pages/ScreenshotScannerPage";
import { UrlScannerPage } from "./pages/UrlScannerPage";

const NAV_ITEMS: Array<{ id: NavTab; label: string; icon: typeof LayoutDashboard }> = [
  { id: "dashboard", label: "Dashboard", icon: LayoutDashboard },
  { id: "investigate", label: "Investigation", icon: FileSearch },
  { id: "url", label: "URL Scanner", icon: Link2 },
  { id: "message", label: "Message", icon: MessageSquareWarning },
  { id: "qr", label: "QR Code", icon: QrCode },
  { id: "screenshot", label: "Screenshot", icon: Camera },
  { id: "incident", label: "Incident / PDF", icon: FileText },
  { id: "history", label: "History", icon: History },
];

export function App() {
  const params = new URLSearchParams(window.location.search);
  const initialUrlParam = params.get("url") || "";
  const initialIncidentParam = params.get("incident") || "";
  const defaultTab: NavTab = initialIncidentParam
    ? "incident"
    : initialUrlParam
      ? "investigate"
      : "dashboard";

  const [activeTab, setActiveTab] = useState<NavTab>(defaultTab);
  const [investigateUrl, setInvestigateUrl] = useState(initialUrlParam);
  const [selectedIncidentId, setSelectedIncidentId] = useState(initialIncidentParam);

  const handleNavigate = (tab: NavTab, navParams?: { incidentId?: string; url?: string }) => {
    if (navParams?.incidentId) {
      setSelectedIncidentId(navParams.incidentId);
    }
    if (navParams?.url) {
      setInvestigateUrl(navParams.url);
    }
    setActiveTab(tab);
  };

  const openIncident = (incidentId: string) => {
    handleNavigate("incident", { incidentId });
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <header className="sticky top-0 z-20 border-b border-slate-800/80 bg-slate-950/90 backdrop-blur">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4 px-4 py-3 sm:px-6">
          <button
            type="button"
            onClick={() => handleNavigate("dashboard")}
            className="flex items-center gap-2.5 text-left"
          >
            <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-gradient-to-br from-cyan-400 to-blue-600 text-slate-950 shadow-lg shadow-cyan-500/20">
              <ShieldCheck className="h-5 w-5" />
            </div>
            <div>
              <div className="text-sm font-bold tracking-tight text-slate-100">
                PhishGuard <span className="text-cyan-400">AI</span>
              </div>
              <div className="text-[11px] text-slate-400">PhishingDNA Threat Intelligence</div>
            </div>
          </button>

          <nav className="flex flex-wrap items-center gap-1">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              const isActive = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => handleNavigate(item.id)}
                  className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                    isActive
                      ? "bg-cyan-500/15 text-cyan-300 border border-cyan-500/40"
                      : "text-slate-400 hover:bg-slate-900 hover:text-slate-200 border border-transparent"
                  }`}
                >
                  <Icon className="h-3.5 w-3.5" />
                  {item.label}
                </button>
              );
            })}
          </nav>
        </div>
      </header>

      <main className="mx-auto max-w-7xl px-4 py-6 sm:px-6">
        {activeTab === "dashboard" && <DashboardPage onNavigate={handleNavigate} />}
        {activeTab === "url" && (
          <UrlScannerPage
            onSendToInvestigate={(u) => handleNavigate("investigate", { url: u })}
          />
        )}
        {activeTab === "message" && <MessageScannerPage />}
        {activeTab === "qr" && <QrScannerPage onOpenIncident={openIncident} />}
        {activeTab === "screenshot" && <ScreenshotScannerPage onOpenIncident={openIncident} />}
        {activeTab === "investigate" && (
          <InvestigatePage initialUrl={investigateUrl} onOpenIncident={openIncident} />
        )}
        {activeTab === "incident" && <IncidentPage incidentId={selectedIncidentId} />}
        {activeTab === "history" && <HistoryPage onOpenIncident={openIncident} />}
      </main>
    </div>
  );
}

export default App;
