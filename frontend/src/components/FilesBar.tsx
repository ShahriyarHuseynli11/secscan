import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { SEV, truncateStart } from "../lib/format";
import type { FileStat } from "../lib/types";

interface Props {
  files: FileStat[];
  onSelect: (file: string) => void;
}

const STACK: { key: "critical" | "high" | "medium" | "low"; sev: keyof typeof SEV }[] = [
  { key: "critical", sev: "CRITICAL" }, { key: "high", sev: "HIGH" }, { key: "medium", sev: "MEDIUM" }, { key: "low", sev: "LOW" },
];

export default function FilesBar({ files, onSelect }: Props) {
  const height = Math.max(180, files.length * 34 + 40);
  const pick = (d: { payload?: FileStat; file?: string }) => {
    const file = d.payload?.file ?? d.file;
    if (file) onSelect(file);
  };
  return (
    <div className="panel p-5">
      <h3 className="label mb-3">Findings per file <span className="normal-case tracking-normal text-faint">- top {files.length}</span></h3>
      {files.length === 0 ? (
        <p className="py-16 text-center text-sm text-mute">Nothing to chart.</p>
      ) : (
        <div style={{ height }} role="img" aria-label="Stacked bar chart of findings per file">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={files} layout="vertical" margin={{ left: 4, right: 12, top: 0, bottom: 0 }} barCategoryGap={6}>
              <CartesianGrid horizontal={false} stroke="#232934" />
              <XAxis type="number" allowDecimals={false} tick={{ fill: "#8a93a2", fontSize: 11 }} axisLine={false} tickLine={false} />
              <YAxis
                type="category" dataKey="file" width={170} axisLine={false} tickLine={false}
                tick={{ fill: "#c3c9d4", fontSize: 11, fontFamily: "'JetBrains Mono Variable', monospace" }}
                tickFormatter={(v: string) => truncateStart(v, 26)}
              />
              <Tooltip
                cursor={{ fill: "rgba(255,255,255,0.04)" }}
                contentStyle={{ background: "#12161c", border: "1px solid #333b49", borderRadius: 8, fontSize: 12 }}
                labelStyle={{ color: "#e9ecf1", fontFamily: "monospace", marginBottom: 4 }}
                itemStyle={{ color: "#e9ecf1" }}
              />
              {STACK.map(({ key, sev }) => (
                <Bar key={key} dataKey={key} name={SEV[sev].label} stackId="s" fill={SEV[sev].hex} cursor="pointer" onClick={pick} />
              ))}
            </BarChart>
          </ResponsiveContainer>
        </div>
      )}
    </div>
  );
}
