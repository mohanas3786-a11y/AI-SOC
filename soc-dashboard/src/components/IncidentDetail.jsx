import { useState, useEffect, useMemo, useCallback } from "react";
import { X, Shield, Globe, FileText, Activity, Plus, CornerDownRight } from "lucide-react";
import { useIncident } from "../context/IncidentContext";

const ALERT_TYPE_TO_MITRE = {
  network_scan: { tactic: "TA0007", technique: "T1046", name: "Discovery / Network Service Scanning" },
  dos: { tactic: "TA0040", technique: "T1498", name: "Impact / Network Denial of Service" },
  ddos: { tactic: "TA0040", technique: "T1498", name: "Impact / Network Denial of Service" },
  brute_force: { tactic: "TA0001", technique: "T1110", name: "Initial Access / Brute Force" },
  privilege_escalation: { tactic: "TA0004", technique: "T1068", name: "Privilege Escalation / Exploitation for Privilege Escalation" },
};

const FALLBACK_MITRE = { tactic: "TA0011", technique: "T1071", name: "Command and Control / Application Layer Protocol" };

const STATUS_OPTIONS = ["new", "investigating", "contained", "resolved", "false_positive"];

const STATUS_COLORS = {
  new: "bg-blue-900/40 text-blue-400",
  investigating: "bg-amber-900/40 text-amber-400",
  contained: "bg-purple-900/40 text-purple-400",
  resolved: "bg-emerald-900/40 text-emerald-400",
  false_positive: "bg-zinc-800/60 text-zinc-400",
};

function severityColor(score) {
  if (score >= 0.5) return "text-destructive";
  if (score >= 0.3) return "text-suspicious";
  return "text-normal";
}

function dispositionBadge(disposition) {
  if (disposition === "Threat") return "bg-red-900/40 text-red-400";
  if (disposition === "Suspicious") return "bg-amber-900/40 text-amber-400";
  return "bg-emerald-900/40 text-emerald-400";
}

function timeAgo(timestamp) {
  if (!timestamp) return "";
  const diff = Date.now() - new Date(timestamp).getTime();
  const mins = Math.floor(diff / 60000);
  if (mins < 1) return "just now";
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h ago`;
  return `${Math.floor(hrs / 24)}d ago`;
}

export default function IncidentDetail() {
  const { activeIncident, selectIncident } = useIncident();
  const [detail, setDetail] = useState(null);
  const [correlations, setCorrelations] = useState([]);
  const [noteContent, setNoteContent] = useState("");
  const [noteAuthor, setNoteAuthor] = useState("analyst");
  const [statusUpdating, setStatusUpdating] = useState(false);
  const [noteAdding, setNoteAdding] = useState(false);
  const [statusMsg, setStatusMsg] = useState(null);

  const fetchDetail = useCallback(async (ticketId) => {
    try {
      const res = await fetch(`/api/v1/incidents/${ticketId}`);
      if (res.ok) setDetail(await res.json());
    } catch { /* ignore */ }
  }, []);

  const fetchCorrelations = useCallback(async (ticketId) => {
    try {
      const res = await fetch(`/api/v1/incidents/${ticketId}/correlations`);
      if (res.ok) setCorrelations(await res.json());
    } catch { setCorrelations([]); }
  }, []);

  useEffect(() => {
    if (!activeIncident) { setDetail(null); setCorrelations([]); return; }
    fetchDetail(activeIncident.ticket_id);
    fetchCorrelations(activeIncident.ticket_id);
  }, [activeIncident, fetchDetail, fetchCorrelations]);

  const handleStatusChange = useCallback(async (newStatus) => {
    if (!activeIncident) return;
    setStatusUpdating(true);
    try {
      const res = await fetch(`/api/v1/incidents/${activeIncident.ticket_id}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status: newStatus }),
      });
      if (res.ok) {
        const updated = await res.json();
        setDetail((prev) => prev ? { ...prev, status: updated.status } : prev);
        selectIncident({ ...activeIncident, status: updated.status });
        setStatusMsg({ type: "success", text: `Status changed to ${newStatus}` });
      } else {
        setStatusMsg({ type: "error", text: `Failed to update status` });
      }
    } catch {
      setStatusMsg({ type: "error", text: "Network error updating status" });
    } finally {
      setStatusUpdating(false);
      setTimeout(() => setStatusMsg(null), 3000);
    }
  }, [activeIncident, selectIncident]);

  const handleAddNote = useCallback(async () => {
    if (!activeIncident || !noteContent.trim()) return;
    setNoteAdding(true);
    try {
      const res = await fetch(`/api/v1/incidents/${activeIncident.ticket_id}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ note: { content: noteContent.trim(), author: noteAuthor } }),
      });
      if (res.ok) {
        setNoteContent("");
        fetchDetail(activeIncident.ticket_id);
        setStatusMsg({ type: "success", text: "Note added" });
      } else {
        setStatusMsg({ type: "error", text: "Failed to add note" });
      }
    } catch {
      setStatusMsg({ type: "error", text: "Network error adding note" });
    } finally {
      setNoteAdding(false);
      setTimeout(() => setStatusMsg(null), 3000);
    }
  }, [activeIncident, noteContent, noteAuthor, fetchDetail]);

  const mitre = useMemo(() => {
    if (!activeIncident) return null;
    return ALERT_TYPE_TO_MITRE[activeIncident.alert_type] ?? FALLBACK_MITRE;
  }, [activeIncident]);

  if (!activeIncident) return null;

  const ticketId = activeIncident.ticket_id;
  const currentDetail = detail || activeIncident;
  const currentStatus = currentDetail.status || "new";

  return (
    <div className="card flex flex-col">
      <div className="mb-3 flex items-center justify-between">
        <h2 className="text-sm font-semibold uppercase tracking-wider text-zinc-400">
          Incident Detail
        </h2>
        <button
          onClick={() => selectIncident(null)}
          className="rounded p-1 text-zinc-500 transition-colors hover:bg-zinc-800 hover:text-zinc-300"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      <div className="space-y-2.5 text-xs">
        <div className="flex items-center justify-between">
          <span className="font-mono text-zinc-300">{ticketId}</span>
          <span className={`rounded px-2 py-0.5 font-mono text-[11px] ${dispositionBadge(currentDetail.disposition)}`}>
            {currentDetail.disposition}
          </span>
        </div>

        <div className="flex items-center gap-2">
          <Activity className="h-3.5 w-3.5 text-zinc-500" />
          <span className="text-zinc-400">Risk:</span>
          <span className={`font-mono font-medium ${severityColor(currentDetail.risk_score)}`}>
            {(currentDetail.risk_score * 100).toFixed(0)}%
          </span>
        </div>

        <div className="flex items-center gap-2">
          <FileText className="h-3.5 w-3.5 text-zinc-500" />
          <span className="text-zinc-400">Alert:</span>
          <span className="font-mono text-zinc-300">
            {currentDetail.alert_type.replace(/_/g, " ")}
          </span>
        </div>

        <div className="flex items-center gap-2">
          <Globe className="h-3.5 w-3.5 text-zinc-500" />
          <span className="text-zinc-400">{currentDetail.source_ip}</span>
          <span className="text-zinc-600">&rarr;</span>
          <span className="font-mono text-zinc-300">{currentDetail.destination_ip}</span>
        </div>

        <div className="flex items-center gap-2">
          <Shield className="h-3.5 w-3.5 text-zinc-500" />
          <span className="text-zinc-400">MITRE:</span>
          <span className="font-mono text-zinc-300">{mitre.tactic} ({mitre.technique})</span>
        </div>
        <div className="pl-6 text-zinc-500">{mitre.name}</div>

        {/* Status Dropdown */}
        <div className="flex items-center gap-2">
          <span className="text-zinc-400">Status:</span>
          <select
            value={currentStatus}
            onChange={(e) => handleStatusChange(e.target.value)}
            disabled={statusUpdating}
            className={`rounded border border-zinc-700 bg-zinc-800 px-2 py-0.5 font-mono text-xs ${STATUS_COLORS[currentStatus] || "text-zinc-300"} disabled:opacity-50`}
          >
            {STATUS_OPTIONS.map((s) => (
              <option key={s} value={s} className="bg-zinc-800 text-zinc-300">{s}</option>
            ))}
          </select>
        </div>

        {/* Status Message */}
        {statusMsg && (
          <div className={`rounded px-2 py-1 text-[11px] font-mono ${
            statusMsg.type === "success" ? "bg-emerald-900/30 text-emerald-400" : "bg-red-900/30 text-red-400"
          }`}>
            {statusMsg.text}
          </div>
        )}

        {/* SHAP Factors */}
        {currentDetail.top_contributing_factors && Object.keys(currentDetail.top_contributing_factors).length > 0 && (
          <>
            <div className="mt-2 border-t border-zinc-800/60 pt-2">
              <span className="text-zinc-400">Top Factors:</span>
            </div>
            {Object.entries(currentDetail.top_contributing_factors).slice(0, 5).map(([feature, impact]) => (
              <div key={feature} className="flex items-center justify-between pl-6">
                <span className="font-mono text-zinc-300 truncate max-w-[140px]">{feature}</span>
                <span className={`font-mono shrink-0 ${impact > 0 ? "text-red-400" : "text-emerald-400"}`}>
                  {impact > 0 ? "+" : ""}{impact.toFixed(4)}
                </span>
              </div>
            ))}
          </>
        )}
      </div>

      {/* Notes Section */}
      <div className="mt-3 border-t border-zinc-800/60 pt-3">
        <span className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
          Notes ({(currentDetail.notes || []).length})
        </span>

        <div className="mt-2 flex flex-col gap-1.5">
          {(currentDetail.notes || []).length === 0 && (
            <p className="text-[11px] text-zinc-600 italic">No notes yet</p>
          )}
          {(currentDetail.notes || []).slice(0, 5).map((note) => (
            <div key={note.id} className="rounded border border-zinc-800/60 bg-zinc-900/50 px-2 py-1.5">
              <div className="flex items-center gap-1.5 text-[10px] text-zinc-500">
                <CornerDownRight className="h-2.5 w-2.5" />
                <span className="font-mono">{note.author}</span>
                <span className="text-zinc-700">&middot;</span>
                <span>{timeAgo(note.created_at)}</span>
              </div>
              <p className="mt-0.5 text-[11px] text-zinc-300">{note.content}</p>
            </div>
          ))}
        </div>

        <div className="mt-2 flex gap-2">
          <input
            type="text"
            value={noteContent}
            onChange={(e) => setNoteContent(e.target.value)}
            placeholder="Add a note..."
            className="min-w-0 flex-1 rounded border border-zinc-700 bg-zinc-800/50 px-2 py-1 text-xs text-zinc-200 placeholder-zinc-600"
          />
          <button
            onClick={handleAddNote}
            disabled={!noteContent.trim() || noteAdding}
            className="inline-flex items-center gap-1 rounded bg-zinc-700 px-2 py-1 text-xs text-zinc-300 hover:bg-zinc-600 disabled:opacity-40"
          >
            <Plus className="h-3 w-3" />
            Add
          </button>
        </div>
      </div>

      {/* Correlations */}
      {correlations.length > 0 && (
        <div className="mt-3 border-t border-zinc-800/60 pt-3">
          <span className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
            Correlated ({correlations.length})
          </span>
          <div className="mt-1.5 flex flex-col gap-1">
            {correlations.slice(0, 5).map((corr) => (
              <button
                key={corr.ticket_id}
                onClick={() => selectIncident(corr)}
                className="flex items-center gap-2 rounded border border-zinc-800/40 bg-zinc-900/30 px-2 py-1 text-left text-[11px] hover:bg-zinc-800/50"
              >
                <span className="font-mono text-zinc-300">{corr.ticket_id}</span>
                <span className={`rounded px-1 py-0.5 text-[10px] font-mono ${dispositionBadge(corr.disposition)}`}>
                  {corr.disposition}
                </span>
                <span className={`ml-auto font-mono ${severityColor(corr.risk_score)}`}>
                  {(corr.risk_score * 100).toFixed(0)}%
                </span>
              </button>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
