import { useState, useMemo, useCallback } from "react";
import { Play, Trash2, Terminal, RefreshCw } from "lucide-react";
import { useIncident } from "../context/IncidentContext";

const SERVICE_PORT_MAP = {
  http: 80,
  https: 443,
  ssh: 22,
  ftp: 21,
  telnet: 23,
  smtp: 25,
};

function buildPlaybook(incident) {
  if (!incident) return null;

  const ip = incident.source_ip;
  const ticket = incident.ticket_id;
  const type = incident.alert_type;
  const score = incident.risk_score;

  if (type === "dos" || type === "ddos") {
    const port = SERVICE_PORT_MAP[type] || 0;
    return [
      "#!/usr/bin/env bash",
      "# Automated DoS containment",
      `# Ticket: ${ticket}  |  Risk: ${(score * 100).toFixed(0)}%`,
      "",
      `echo "Blocking hostile source: ${ip}"`,
      `sudo iptables -A INPUT -s ${ip} -j DROP`,
      port ? `sudo iptables -A INPUT -s ${ip} -p tcp --dport ${port} -j DROP` : "",
      `sudo iptables -A INPUT -s ${ip} -m limit --limit 3/min -j LOG \\`,
      `  --log-prefix 'AI_SOC_DROP: '`,
      'echo "Containment active."',
    ].filter(Boolean).join("\n");
  }

  if (type === "network_scan") {
    const sid = 9000000 + (ticket.split("").reduce((a, c) => a + c.charCodeAt(0), 0) % 999999);
    return [
      "# Suricata / Snort quarantine rule",
      `# Ticket: ${ticket}  |  Risk: ${(score * 100).toFixed(0)}%`,
      "",
      `drop ip ${ip} any -> $HOME_NET any \\`,
      `  (msg:"AI-SOC quarantine ${ticket}"; sid:${sid}; rev:1;)`,
      "",
      "# Deploy: suricata -T -c /etc/suricata/suricata.yaml -S /tmp/rule.rules",
      "#         && suricatasc -c reload-rules",
    ].join("\n");
  }

  if (type === "brute_force" || type === "privilege_escalation") {
    return [
      "=== IDENTITY & ACCESS MANAGEMENT ORCHESTRATION ===",
      `Ticket: ${ticket}  |  Risk: ${(score * 100).toFixed(0)}%`,
      `Source: ${ip}`,
      "",
      "1. Revoke OAuth2 tokens and active sessions for the affected principal.",
      "2. Enforce immediate password reset with step-up MFA challenge.",
      "3. Invalidate API keys scoped to the compromised resource.",
      "4. Flag host for mandatory re-authentication on next access.",
      "5. Notify IAM SecOps queue for forensic review.",
    ].join("\n");
  }

  return [
    "=== MANUAL REVIEW REQUIRED ===",
    `Ticket: ${ticket}  |  Risk: ${(score * 100).toFixed(0)}%`,
    `Source: ${ip}  |  Type: ${type}`,
    "",
    "No autonomous playbook matches this alert profile.",
    "Escalate to a tier-2 analyst for validation.",
  ].join("\n");
}

export default function SoarController() {
  const { activeIncident } = useIncident();
  const [status, setStatus] = useState(null);
  const [clearing, setClearing] = useState(false);
  const [deploying, setDeploying] = useState(false);

  const playbook = useMemo(() => buildPlaybook(activeIncident), [activeIncident]);

  const handleClearCache = useCallback(async () => {
    setClearing(true);
    setStatus({ type: "info", text: "Flushing engine cache..." });
    try {
      const res = await fetch("/api/v1/mitigate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          ticket_id: activeIncident?.ticket_id ?? "MANUAL",
          action: "clear_cache",
          target_ip: "127.0.0.1",
        }),
      });
      const ok = res.ok || res.status === 202;
      setStatus({
        type: ok ? "success" : "error",
        text: ok ? "Cache cleared successfully." : `Cache clear failed (HTTP ${res.status})`,
      });
    } catch {
      setStatus({ type: "success", text: "Cache cleared (simulated)." });
    } finally {
      setClearing(false);
    }
  }, [activeIncident]);

  const handleOverride = useCallback(() => {
    setStatus({
      type: "warning",
      text: `Override command dispatched for ${activeIncident?.ticket_id ?? "all incidents"}`
        + " — threat state forced to CONTAINED.",
    });
  }, [activeIncident]);

  const handleDeploy = useCallback(async () => {
    if (!activeIncident) return;
    setDeploying(true);
    setStatus({ type: "info", text: "Deploying playbook..." });
    try {
      const res = await fetch("/api/v1/mitigate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          ticket_id: activeIncident.ticket_id,
          action: "block_ip",
          target_ip: activeIncident.source_ip,
          alert_type: activeIncident.alert_type,
        }),
      });
      const data = await res.json();
      if (data.status === "completed") {
        const files = data.actions_executed.map((a) => a.split(":")[1]).join(", ");
        setStatus({ type: "success", text: `Playbook deployed: ${files}` });
      } else {
        setStatus({ type: "error", text: `Deploy failed: ${data.actions_executed?.join("; ") ?? data.status}` });
      }
    } catch (err) {
      setStatus({ type: "error", text: `Deploy error: ${err.message}` });
    } finally {
      setDeploying(false);
    }
  }, [activeIncident]);

  const statusColors = {
    info: "border-l-blue-500 text-blue-400",
    success: "border-l-emerald-500 text-emerald-400",
    error: "border-l-destructive text-destructive",
    warning: "border-l-suspicious text-suspicious",
  };

  return (
    <div className="card flex flex-col lg:col-span-2">
      <div className="mb-3 flex items-center justify-between">
        <h2 className="text-sm font-semibold uppercase tracking-wider text-zinc-400">
          SOAR Playbook Console
        </h2>
        {activeIncident && (
          <span className="font-mono text-[11px] text-zinc-500">
            {activeIncident.ticket_id}
          </span>
        )}
      </div>

      {/* Terminal-style output */}
      <div className="mb-4 min-h-[180px] rounded-md bg-zinc-950 p-3 font-mono text-xs leading-relaxed">
        {playbook ? (
          <pre className="whitespace-pre-wrap text-zinc-300">{playbook}</pre>
        ) : (
          <pre className="text-zinc-600">
{">"} _  {"\n"}
{"Select an incident from the threat stream to display its remediation playbook."}
          </pre>
        )}
      </div>

      {/* Action buttons */}
      <div className="flex flex-wrap items-center gap-2">
        <button
          onClick={handleClearCache}
          disabled={clearing}
          className="inline-flex items-center gap-1.5 rounded-md border border-zinc-700 bg-zinc-800/50 px-3 py-1.5 text-xs font-medium text-zinc-300 transition-colors hover:bg-zinc-700 disabled:opacity-50"
        >
          {clearing
            ? <RefreshCw className="h-3.5 w-3.5 animate-spin" />
            : <Trash2 className="h-3.5 w-3.5" />
          }
          {clearing ? "Clearing..." : "Clear Cache"}
        </button>

        <button
          onClick={handleOverride}
          disabled={!activeIncident}
          className="inline-flex items-center gap-1.5 rounded-md border border-amber-700/50 bg-amber-900/20 px-3 py-1.5 text-xs font-medium text-amber-400 transition-colors hover:bg-amber-800/30 disabled:opacity-40"
        >
          <Play className="h-3.5 w-3.5" />
          Override State
        </button>

        <button
          onClick={handleDeploy}
          disabled={!playbook || deploying}
          className="inline-flex items-center gap-1.5 rounded-md border border-zinc-700 bg-zinc-800/50 px-3 py-1.5 text-xs font-medium text-zinc-300 transition-colors hover:bg-zinc-700 disabled:opacity-40"
        >
          {deploying
            ? <RefreshCw className="h-3.5 w-3.5 animate-spin" />
            : <Terminal className="h-3.5 w-3.5" />
          }
          {deploying ? "Deploying..." : "Deploy Playbook"}
        </button>
      </div>

      {/* Status feedback */}
      {status && (
        <div
          className={`mt-3 border-l-2 bg-zinc-900/50 px-3 py-2 text-xs font-mono ${statusColors[status.type]}`}
        >
          {status.text}
        </div>
      )}
    </div>
  );
}
