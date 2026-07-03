import { Activity, Shield, AlertTriangle, Server } from "lucide-react";
import { IncidentProvider } from "./context/IncidentContext";
import useSocketPolling from "./hooks/useSocketPolling";
import ThreatStream from "./components/ThreatStream";
import ShapExplainer from "./components/ShapExplainer";
import SoarController from "./components/SoarController";

function SummaryCards({ incidents }) {
  const activeThreats = incidents.filter((i) => i.disposition === "Threat").length;
  const suspicious = incidents.filter((i) => i.disposition === "Suspicious").length;
  const normal = incidents.filter((i) => i.disposition === "Normal").length;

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
      value: 64,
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
  const { incidents, loading } = useSocketPolling();

  return (
    <div className="mx-auto flex min-h-screen max-w-7xl flex-col p-6">
      <header className="mb-8 flex items-center justify-between border-b border-zinc-800/60 pb-4">
        <div className="flex items-center gap-3">
          <Shield className="h-7 w-7 text-suspicious" />
          <h1 className="text-2xl font-bold tracking-tight text-zinc-100">
            AI-SOC Analyst
          </h1>
        </div>
        <span className="font-mono text-xs text-zinc-500">v0.1.0</span>
      </header>

      <SummaryCards incidents={incidents} />

      <section className="mb-6 grid flex-1 grid-cols-1 gap-6 lg:grid-cols-3">
        <div className="card lg:col-span-2">
          <h2 className="mb-4 text-sm font-semibold uppercase tracking-wider text-zinc-400">
            Incident Timeline
          </h2>
          <div className="flex h-64 items-center justify-center rounded-md border border-dashed border-zinc-700">
            <p className="text-sm text-zinc-600">Chart placeholder</p>
          </div>
        </div>

        <ThreatStream incidents={incidents} loading={loading} />
      </section>

      <section className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <ShapExplainer />
        <SoarController />
      </section>

      <footer className="mt-8 border-t border-zinc-800/60 pt-4 text-center text-xs text-zinc-600">
        AI-SOC Analyst &mdash; Security Operations Dashboard
      </footer>
    </div>
  );
}

export default function App() {
  return (
    <IncidentProvider>
      <Dashboard />
    </IncidentProvider>
  );
}
