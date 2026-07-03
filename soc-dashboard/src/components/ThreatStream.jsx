import { useMemo } from "react";
import { AlertTriangle, Search, Skull, Info } from "lucide-react";
import { useIncident } from "../context/IncidentContext";

function severityConfig(riskScore) {
  if (riskScore >= 0.5) {
    return {
      border: "border-l-destructive",
      glow: "glow-destructive",
      badge: "badge-destructive",
      icon: Skull,
      label: "Critical",
    };
  }
  if (riskScore >= 0.3) {
    return {
      border: "border-l-suspicious",
      glow: "glow-suspicious",
      badge: "badge-suspicious",
      icon: AlertTriangle,
      label: "Suspicious",
    };
  }
  return {
    border: "border-l-normal",
    glow: "glow-normal",
    badge: "badge-normal",
    icon: Info,
    label: "Normal",
  };
}

function timeAgo(timestamp) {
  const diff = Date.now() - new Date(timestamp).getTime();
  const mins = Math.floor(diff / 60000);
  if (mins < 1) return "just now";
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h ago`;
  return `${Math.floor(hrs / 24)}d ago`;
}

function IncidentRow({ incident, isActive, onSelect }) {
  const cfg = severityConfig(incident.risk_score);
  const Icon = cfg.icon;

  return (
    <button
      onClick={() => onSelect(incident)}
      className={`w-full rounded-md border border-zinc-800/60 border-l-2 bg-surface-card px-3 py-2.5 text-left transition-all hover:bg-surface-hover ${
        isActive ? `${cfg.border} ${cfg.glow} ring-1 ring-inset ring-zinc-700` : cfg.border
      }`}
    >
      <div className="flex items-center gap-2">
        <Icon className={`h-4 w-4 shrink-0 ${
          cfg.label === "Critical" ? "text-destructive" :
          cfg.label === "Suspicious" ? "text-suspicious" :
          "text-normal"
        }`} />
        <span className="flex-1 truncate font-mono text-xs font-medium text-zinc-200">
          {incident.ticket_id}
        </span>
        <span className={cfg.badge}>{cfg.label}</span>
        <span className="font-mono text-[11px] tabular-nums text-zinc-500">
          {(incident.risk_score * 100).toFixed(0)}
        </span>
      </div>
      <div className="mt-1 flex items-center gap-2 text-[11px] text-zinc-500">
        <Search className="h-3 w-3" />
        <span className="truncate">{incident.source_ip}</span>
        <span className="text-zinc-700">&rarr;</span>
        <span className="truncate">{incident.destination_ip}</span>
        <span className="ml-auto shrink-0 tabular-nums">{timeAgo(incident.timestamp)}</span>
      </div>
      <div className="mt-0.5 text-[11px] text-zinc-600">
        {incident.alert_type.replace(/_/g, " ")}
      </div>
    </button>
  );
}

export default function ThreatStream({ incidents, loading }) {
  const { activeIncident, selectIncident } = useIncident();

  const sorted = useMemo(() => {
    const copy = [...incidents];
    const order = { Threat: 0, Suspicious: 1, Normal: 2 };
    copy.sort((a, b) => (order[a.disposition] ?? 3) - (order[b.disposition] ?? 3));
    return copy;
  }, [incidents]);

  return (
    <div className="card flex flex-col">
      <div className="mb-3 flex items-center justify-between">
        <h2 className="text-sm font-semibold uppercase tracking-wider text-zinc-400">
          Live Threat Stream
        </h2>
        <span className="font-mono text-[11px] text-zinc-600">
          {incidents.length} incidents
        </span>
      </div>

      <div className="flex flex-col gap-2 overflow-y-auto pr-1" style={{ maxHeight: "480px" }}>
        {loading && sorted.length === 0 && (
          <div className="py-8 text-center text-sm text-zinc-600">Loading...</div>
        )}

        {!loading && sorted.length === 0 && (
          <div className="py-8 text-center text-sm text-zinc-600">
            No active incidents
          </div>
        )}

        {sorted.map((inc) => (
          <IncidentRow
            key={inc.ticket_id}
            incident={inc}
            isActive={activeIncident?.ticket_id === inc.ticket_id}
            onSelect={selectIncident}
          />
        ))}
      </div>

      {activeIncident && (
        <div className="mt-3 rounded border border-dashed border-zinc-700 bg-zinc-900/50 p-2 text-[11px] text-zinc-500">
          <span className="text-zinc-400">Active focus: </span>
          <span className="font-mono text-zinc-300">{activeIncident.ticket_id}</span>
          <span className="mx-1 text-zinc-700">|</span>
          <span className="text-zinc-400">{activeIncident.source_ip}</span>
        </div>
      )}
    </div>
  );
}
