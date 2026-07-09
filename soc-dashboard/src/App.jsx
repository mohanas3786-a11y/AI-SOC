import { Activity, Shield, AlertTriangle, Server, LogOut, Loader2 } from "lucide-react";
import { IncidentProvider } from "./context/IncidentContext";
import { AuthProvider, useAuth } from "./context/AuthContext";
import useSocketPolling from "./hooks/useSocketPolling";
import ErrorBoundary from "./components/ErrorBoundary";
import ThreatStream from "./components/ThreatStream";
import ShapExplainer from "./components/ShapExplainer";
import SoarController from "./components/SoarController";
import TimelineChart from "./components/TimelineChart";
import IncidentDetail from "./components/IncidentDetail";
import LoginPage from "./components/LoginPage";

function SummaryCards({ incidents }) {
  const activeThreats = incidents.filter((i) => i.disposition === "Threat").length;
  const suspicious = incidents.filter((i) => i.disposition === "Suspicious").length;
  const normal = incidents.filter((i) => i.disposition === "Normal").length;
  const hosts = new Set();
  incidents.forEach((i) => {
    if (i.source_ip) hosts.add(i.source_ip);
    if (i.destination_ip) hosts.add(i.destination_ip);
  });

  const cards = [
    {
      label: "Active Threats",
      value: activeThreats,
      icon: AlertTriangle,
      class: "destructive",
    },
    {
      label: "Suspicious",
      value: suspicious,
      icon: Shield,
      class: "suspicious",
    },
    {
      label: "Normal Events",
      value: normal,
      icon: Activity,
      class: "normal",
    },
    {
      label: "Monitored Hosts",
      value: hosts.size || "—",
      icon: Server,
      class: "normal",
    },
  ];

  return (
    <section className="mb-8 grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
      {cards.map((card) => {
        const Icon = card.icon;
        return (
          <div
            key={card.label}
            className={`card flex items-start gap-4 border-l-2 ${
              card.class === "destructive"
                ? "border-l-destructive"
                : card.class === "suspicious"
                  ? "border-l-suspicious"
                  : "border-l-normal"
            }`}
          >
            <div
              className={`rounded-lg p-2 ${
                card.class === "destructive"
                  ? "bg-destructive-muted/30 text-destructive"
                  : card.class === "suspicious"
                    ? "bg-suspicious-muted/30 text-suspicious"
                    : "bg-normal-muted/30 text-normal"
              }`}
            >
              <Icon className="h-5 w-5" />
            </div>
            <div className="flex flex-col">
              <span className="font-mono text-2xl font-semibold text-zinc-100">
                {card.value}
              </span>
              <span className="text-sm text-zinc-400">{card.label}</span>
            </div>
          </div>
        );
      })}
    </section>
  );
}

function Dashboard() {
  const { incidents, loading, error } = useSocketPolling();
  const { user, logout } = useAuth();

  return (
    <div className="mx-auto flex min-h-screen max-w-7xl flex-col p-6">
      <header className="mb-8 flex items-center justify-between border-b border-zinc-800/60 pb-4">
        <div className="flex items-center gap-3">
          <Shield className="h-7 w-7 text-suspicious" />
          <h1 className="text-2xl font-bold tracking-tight text-zinc-100">
            AI-SOC Analyst
          </h1>
        </div>
        <div className="flex items-center gap-3">
          {error && (
            <span className="rounded bg-zinc-800/60 px-2 py-1 font-mono text-[11px] text-zinc-500">
              {error}
            </span>
          )}
          <span className="hidden text-xs text-zinc-500 sm:inline">
            {user?.username}
          </span>
          <button
            onClick={logout}
            className="flex items-center gap-1.5 rounded-md bg-zinc-800/60 px-2.5 py-1.5 text-xs text-zinc-400 transition-colors hover:bg-zinc-700/60 hover:text-zinc-200"
          >
            <LogOut className="h-3.5 w-3.5" />
            Logout
          </button>
          <span className="font-mono text-xs text-zinc-500">v0.3.0</span>
        </div>
      </header>

      <ErrorBoundary fallback="Summary Cards Error">
        <SummaryCards incidents={incidents} />
      </ErrorBoundary>

      <section className="mb-6 grid flex-1 grid-cols-1 gap-6 lg:grid-cols-3">
        <div className="lg:col-span-2">
          <ErrorBoundary fallback="Timeline Chart Error">
            <TimelineChart incidents={incidents} />
          </ErrorBoundary>
        </div>

        <ErrorBoundary fallback="Incident Timeline Error">
          <ThreatStream incidents={incidents} loading={loading} />
        </ErrorBoundary>
      </section>

      <section className="mb-6 grid grid-cols-1 gap-6 lg:grid-cols-4">
        <div className="lg:col-span-1">
          <ErrorBoundary fallback="SHAP Explainer Error">
            <ShapExplainer />
          </ErrorBoundary>
        </div>
        <div className="lg:col-span-1">
          <ErrorBoundary fallback="Incident Detail Error">
            <IncidentDetail />
          </ErrorBoundary>
        </div>
        <div className="lg:col-span-2">
          <ErrorBoundary fallback="SOAR Controller Error">
            <SoarController />
          </ErrorBoundary>
        </div>
      </section>

      <footer className="mt-8 border-t border-zinc-800/60 pt-4 text-center text-xs text-zinc-600">
        AI-SOC Analyst &mdash; Security Operations Dashboard
      </footer>
    </div>
  );
}

function AuthenticatedApp() {
  const { isAuthenticated, loading } = useAuth();

  if (loading) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-surface">
        <Loader2 className="h-6 w-6 animate-spin text-suspicious" />
      </div>
    );
  }

  if (!isAuthenticated) {
    return <LoginPage />;
  }

  return (
    <IncidentProvider>
      <Dashboard />
    </IncidentProvider>
  );
}

export default function App() {
  return (
    <AuthProvider>
      <AuthenticatedApp />
    </AuthProvider>
  );
}
