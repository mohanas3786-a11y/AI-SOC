import { useMemo } from "react";
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  Cell,
} from "recharts";
import { useIncident } from "../context/IncidentContext";

function severityPalette(riskScore) {
  if (riskScore >= 0.5) return { fill: "#dc2626", bg: "bg-destructive-muted/20" };
  if (riskScore >= 0.3) return { fill: "#f59e0b", bg: "bg-suspicious-muted/20" };
  return { fill: "#10b981", bg: "bg-normal-muted/20" };
}

function CustomTooltip({ active, payload }) {
  if (!active || !payload?.length) return null;
  const row = payload[0].payload;
  return (
    <div className="rounded border border-zinc-700 bg-zinc-900 px-3 py-2 text-xs shadow-xl">
      <p className="font-mono text-zinc-300">{row.feature}</p>
      <p className="font-mono text-zinc-400">
        SHAP impact: <span className="text-zinc-200">{row.impact.toFixed(6)}</span>
      </p>
    </div>
  );
}

export default function ShapExplainer() {
  const { activeIncident } = useIncident();

  const chartData = useMemo(() => {
    if (!activeIncident?.top_contributing_factors) return [];
    const entries = Object.entries(activeIncident.top_contributing_factors)
      .map(([feature, impact]) => ({ feature, impact: Math.abs(impact) }))
      .sort((a, b) => b.impact - a.impact)
      .slice(0, 3);
    return entries;
  }, [activeIncident]);

  const palette = activeIncident
    ? severityPalette(activeIncident.risk_score)
    : severityPalette(0);

  if (!activeIncident) {
    return (
      <div className="card flex flex-col">
        <h2 className="mb-4 text-sm font-semibold uppercase tracking-wider text-zinc-400">
          SHAP Feature Attribution
        </h2>
        <div className="flex flex-1 items-center justify-center rounded-md border border-dashed border-zinc-700">
          <p className="text-sm text-zinc-600">
            Select an incident from the threat stream
          </p>
        </div>
      </div>
    );
  }

  return (
    <div className="card flex flex-col">
      <div className="mb-3 flex items-center justify-between">
        <h2 className="text-sm font-semibold uppercase tracking-wider text-zinc-400">
          SHAP Feature Attribution
        </h2>
        <span className="font-mono text-[11px] text-zinc-500">
          {activeIncident.ticket_id}
        </span>
      </div>

      {chartData.length === 0 ? (
        <div className="flex flex-1 items-center justify-center rounded-md border border-dashed border-zinc-700">
          <p className="text-sm text-zinc-600">
            No SHAP data available for this incident
          </p>
        </div>
      ) : (
        <div className={`rounded-md ${palette.bg} p-3`}>
          <ResponsiveContainer width="100%" height={160}>
            <BarChart
              data={chartData}
              layout="vertical"
              margin={{ top: 4, right: 16, bottom: 4, left: 8 }}
              barSize={20}
            >
              <XAxis type="number" hide />
              <YAxis
                type="category"
                dataKey="feature"
                tick={{ fill: "#a1a1aa", fontSize: 11, fontFamily: "JetBrains Mono, monospace" }}
                axisLine={false}
                tickLine={false}
                width={140}
              />
              <Tooltip content={<CustomTooltip />} cursor={false} />
              <Bar dataKey="impact" radius={[0, 3, 3, 0]}>
                {chartData.map((_, i) => (
                  <Cell key={i} fill={palette.fill} fillOpacity={0.85} />
                ))}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>
      )}
    </div>
  );
}
