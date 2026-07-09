import { useMemo } from "react";
import {
  AreaChart,
  Area,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  CartesianGrid,
} from "recharts";

function CustomTooltip({ active, payload, label }) {
  if (!active || !payload?.length) return null;
  return (
    <div className="rounded border border-zinc-700 bg-zinc-900 px-3 py-2 text-xs shadow-xl">
      <p className="mb-1 font-mono text-zinc-400">{label}</p>
      {payload.map((p) => (
        <p key={p.dataKey} className="font-mono" style={{ color: p.color }}>
          {p.dataKey}: {p.value}
        </p>
      ))}
    </div>
  );
}

const HOUR_MS = 3600000;

export default function TimelineChart({ incidents }) {
  const chartData = useMemo(() => {
    if (!incidents.length) return [];
    const buckets = {};
    for (const inc of incidents) {
      if (!inc.timestamp) continue;
      const d = new Date(inc.timestamp);
      const bucket = d.getTime() - (d.getTime() % HOUR_MS);
      if (!buckets[bucket]) buckets[bucket] = { Threat: 0, Suspicious: 0, Normal: 0 };
      buckets[bucket][inc.disposition] = (buckets[bucket][inc.disposition] || 0) + 1;
    }
    return Object.entries(buckets)
      .sort(([a], [b]) => a - b)
      .map(([ts, counts]) => ({
        time: new Date(Number(ts)).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }),
        ...counts,
      }));
  }, [incidents]);

  if (!chartData.length) {
    return (
      <div className="card">
        <h2 className="mb-4 text-sm font-semibold uppercase tracking-wider text-zinc-400">
          Incident Timeline
        </h2>
        <div className="flex h-64 items-center justify-center rounded-md border border-dashed border-zinc-700">
          <p className="text-sm text-zinc-600">
            No incident data to display
          </p>
        </div>
      </div>
    );
  }

  return (
    <div className="card">
      <h2 className="mb-4 text-sm font-semibold uppercase tracking-wider text-zinc-400">
        Incident Timeline
      </h2>
      <ResponsiveContainer width="100%" height={256}>
        <AreaChart data={chartData} margin={{ top: 8, right: 8, bottom: 0, left: -16 }}>
          <CartesianGrid strokeDasharray="3 3" stroke="#27272a" />
          <XAxis
            dataKey="time"
            tick={{ fill: "#a1a1aa", fontSize: 11 }}
            axisLine={false}
            tickLine={false}
          />
          <YAxis
            tick={{ fill: "#a1a1aa", fontSize: 11 }}
            axisLine={false}
            tickLine={false}
            allowDecimals={false}
          />
          <Tooltip content={<CustomTooltip />} />
          <Area
            type="monotone"
            dataKey="Threat"
            stackId="1"
            stroke="#dc2626"
            fill="#dc2626"
            fillOpacity={0.3}
          />
          <Area
            type="monotone"
            dataKey="Suspicious"
            stackId="1"
            stroke="#f59e0b"
            fill="#f59e0b"
            fillOpacity={0.25}
          />
          <Area
            type="monotone"
            dataKey="Normal"
            stackId="1"
            stroke="#10b981"
            fill="#10b981"
            fillOpacity={0.15}
          />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  );
}
