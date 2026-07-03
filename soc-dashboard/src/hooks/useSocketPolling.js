import { useState, useEffect, useRef, useCallback } from "react";

const POLL_INTERVAL = 2000;
const API_ALERTS = "/api/v1/alerts";

const MOCK_INCIDENTS = [
  {
    ticket_id: "INC-2026-0412",
    source_ip: "185.220.101.84",
    destination_ip: "10.0.1.25",
    alert_type: "brute_force",
    risk_score: 0.93,
    disposition: "Threat",
    top_contributing_factors: { "count": 0.142, "dst_host_srv_count": 0.098, "serror_rate": 0.087 },
  },
  {
    ticket_id: "INC-2026-0411",
    source_ip: "91.121.87.34",
    destination_ip: "10.0.2.10",
    alert_type: "network_scan",
    risk_score: 0.67,
    disposition: "Threat",
    top_contributing_factors: { "diff_srv_rate": 0.119, "dst_host_diff_srv_rate": 0.092, "count": 0.071 },
  },
  {
    ticket_id: "INC-2026-0410",
    source_ip: "192.168.1.100",
    destination_ip: "10.0.0.5",
    alert_type: "dos",
    risk_score: 0.45,
    disposition: "Suspicious",
    top_contributing_factors: { "count": 0.089, "srv_count": 0.064, "same_srv_rate": 0.052 },
  },
  {
    ticket_id: "INC-2026-0409",
    source_ip: "10.0.3.18",
    destination_ip: "10.0.0.1",
    alert_type: "privilege_escalation",
    risk_score: 0.38,
    disposition: "Suspicious",
    top_contributing_factors: { "su_attempted": 0.121, "num_failed_logins": 0.073, "hot": 0.041 },
  },
  {
    ticket_id: "INC-2026-0408",
    source_ip: "172.16.0.50",
    destination_ip: "10.0.1.5",
    alert_type: "normal_traffic",
    risk_score: 0.12,
    disposition: "Normal",
    top_contributing_factors: { "src_bytes": 0.031, "dst_bytes": 0.027, "duration": 0.014 },
  },
];

function generateLiveIncidents(base) {
  const now = new Date();
  const variants = [
    { ip: "45.33.32.156", type: "network_scan", score: () => 0.5 + Math.random() * 0.45 },
    { ip: "89.248.165.58", type: "brute_force", score: () => 0.6 + Math.random() * 0.35 },
    { ip: "198.51.100.23", type: "dos", score: () => 0.3 + Math.random() * 0.3 },
    { ip: "203.0.113.42", type: "privilege_escalation", score: () => 0.35 + Math.random() * 0.25 },
  ];

  const incidents = base.map((inc, i) => {
    const varIdx = i % variants.length;
    const v = variants[varIdx];
    const score = typeof v.score === "function" ? v.score() : inc.risk_score;
    return {
      ...inc,
      risk_score: Math.round(score * 10000) / 10000,
      source_ip: v.ip,
      alert_type: v.type,
      disposition: score >= 0.5 ? "Threat" : score >= 0.3 ? "Suspicious" : "Normal",
      timestamp: new Date(now.getTime() - i * 45000).toISOString(),
    };
  });

  if (Math.random() < 0.3) {
    const v = variants[Math.floor(Math.random() * variants.length)];
    const score = 0.4 + Math.random() * 0.5;
    incidents.unshift({
      ticket_id: `INC-2026-${String(4100 + Math.floor(Math.random() * 900)).padStart(4, "0")}`,
      source_ip: v.ip,
      destination_ip: `10.0.${Math.floor(Math.random() * 10)}.${Math.floor(Math.random() * 254)}`,
      alert_type: v.type,
      risk_score: Math.round(score * 10000) / 10000,
      disposition: score >= 0.5 ? "Threat" : score >= 0.3 ? "Suspicious" : "Normal",
      timestamp: now.toISOString(),
      top_contributing_factors: {},
    });
  }

  return incidents.slice(0, 8);
}

export default function useSocketPolling() {
  const [incidents, setIncidents] = useState(() =>
    generateLiveIncidents(MOCK_INCIDENTS),
  );
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const mountedRef = useRef(true);

  const fetchAlerts = useCallback(async () => {
    try {
      const res = await fetch(API_ALERTS, { signal: AbortSignal.timeout(3000) });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      if (mountedRef.current) {
        setIncidents(data.incidents ?? data);
        setError(null);
      }
    } catch (err) {
      if (err.name === "AbortError") return;
      if (mountedRef.current) {
        setIncidents((prev) => generateLiveIncidents(prev));
        setError(err.message);
      }
    } finally {
      if (mountedRef.current) setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchAlerts();
    const id = setInterval(fetchAlerts, POLL_INTERVAL);
    return () => {
      mountedRef.current = false;
      clearInterval(id);
    };
  }, [fetchAlerts]);

  return { incidents, loading, error };
}
