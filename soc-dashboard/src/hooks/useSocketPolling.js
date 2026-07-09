import { useState, useEffect, useRef, useCallback } from "react";

const POLL_INTERVAL = 5000;
const API_ALERTS = "/api/v1/alerts";
const WS_URL = `${window.location.protocol === "https:" ? "wss:" : "ws:"}//${window.location.host}/ws/alerts`;

export default function useSocketPolling() {
  const [incidents, setIncidents] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const mountedRef = useRef(true);
  const wsRef = useRef(null);
  const reconnectTimer = useRef(null);

  const handleIncidents = useCallback((data) => {
    if (!mountedRef.current) return;
    setIncidents(data.incidents ?? data);
    setError(null);
  }, []);

  const connectWs = useCallback(() => {
    if (!mountedRef.current) return;
    try {
      const ws = new WebSocket(WS_URL);
      ws.onmessage = (event) => {
        try {
          const alert = JSON.parse(event.data);
          if (mountedRef.current) {
            setIncidents((prev) => [alert, ...prev].slice(0, 200));
            setError(null);
          }
        } catch {
          // ignore malformed messages
        }
      };
      ws.onopen = () => {
        if (mountedRef.current) setError(null);
      };
      ws.onclose = () => {
        if (mountedRef.current) {
          reconnectTimer.current = setTimeout(connectWs, 3000);
        }
      };
      ws.onerror = () => {
        ws.close();
      };
      wsRef.current = ws;
    } catch {
      reconnectTimer.current = setTimeout(connectWs, 3000);
    }
  }, []);

  const fetchAlerts = useCallback(async () => {
    try {
      const res = await fetch(API_ALERTS, { signal: AbortSignal.timeout(15000) });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      if (mountedRef.current) {
        handleIncidents(data);
      }
    } catch (err) {
      if (err.name === "AbortError" || err.name === "TimeoutError") return;
      if (mountedRef.current) {
        setError(err.message);
      }
    } finally {
      if (mountedRef.current) setLoading(false);
    }
  }, [handleIncidents]);

  useEffect(() => {
    mountedRef.current = true;

    connectWs();

    const timer = setTimeout(fetchAlerts, 300);
    const id = setInterval(fetchAlerts, POLL_INTERVAL);

    return () => {
      mountedRef.current = false;
      clearTimeout(timer);
      clearInterval(id);
      clearTimeout(reconnectTimer.current);
      if (wsRef.current) {
        wsRef.current.onclose = null;
        wsRef.current.close();
      }
    };
  }, [fetchAlerts, connectWs]);

  return { incidents, loading, error };
}
