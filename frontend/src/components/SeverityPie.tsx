import { Cell, Pie, PieChart, ResponsiveContainer, Tooltip } from "recharts";
import { SEV, SEVERITIES, fmtNumber } from "../lib/format";
import type { Severity } from "../lib/types";

interface Props {
  counts: Record<Severity, number>;
  active: Severity[];
  onSelect: (s: Severity) => void;
}

export default function SeverityPie({ counts, active, onSelect }: Props) {
  const total = SEVERITIES.reduce((n, s) => n + counts[s], 0);
  const data = SEVERITIES.map((s) => ({ name: s, value: counts[s] })).filter((d) => d.value > 0);

  return (
    <div className="panel p-5">
      <h3 className="label mb-3">Severity distribution</h3>
      {total === 0 ? (
        <p className="py-16 text-center text-sm text-mute">No findings - a clean scan.</p>
      ) : (
        <>
          <div className="relative h-52" role="img" aria-label={`Severity distribution of ${total} findings`}>
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={data} dataKey="value" nameKey="name" innerRadius="62%" outerRadius="92%"
                  paddingAngle={2} stroke="#0e1116" strokeWidth={3} cursor="pointer"
                  onClick={(d: { name: Severity }) => onSelect(d.name)}
                >
                  {data.map((d) => (
                    <Cell key={d.name} fill={SEV[d.name as Severity].hex} fillOpacity={active.length === 0 || active.includes(d.name as Severity) ? 1 : 0.28} />
                  ))}
                </Pie>
                <Tooltip
                  contentStyle={{ background: "#12161c", border: "1px solid #333b49", borderRadius: 8, fontSize: 12 }}
                  itemStyle={{ color: "#e9ecf1" }}
                  formatter={(v: number, name: string) => [fmtNumber(v), SEV[name as Severity]?.label ?? name]}
                />
              </PieChart>
            </ResponsiveContainer>
            <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
              <span className="num text-3xl font-bold">{fmtNumber(total)}</span>
              <span className="label">findings</span>
            </div>
          </div>
          <ul className="mt-3 grid grid-cols-2 gap-x-4 gap-y-1.5 text-sm">
            {SEVERITIES.map((s) => (
              <li key={s}>
                <button onClick={() => onSelect(s)} className="flex w-full items-center justify-between gap-2 rounded px-1 py-0.5 text-left hover:bg-ink-700/60">
                  <span className="flex items-center gap-2"><span className={`h-2 w-2 rounded-full ${SEV[s].bar}`} />{SEV[s].label}</span>
                  <span className="num font-mono text-xs text-mute">{counts[s]}</span>
                </button>
              </li>
            ))}
          </ul>
        </>
      )}
    </div>
  );
}
