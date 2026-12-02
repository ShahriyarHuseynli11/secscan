import { SEV } from "../lib/format";
import type { Severity } from "../lib/types";

interface Props {
  code: string;
  startLine: number | null;
  flaggedFrom: number | null;
  flaggedTo: number | null;
  severity: Severity;
}

/** Renders untrusted code as plain text nodes (React escapes everything). */
export default function CodeSnippet({ code, startLine, flaggedFrom, flaggedTo, severity }: Props) {
  if (!code.trim()) {
    return <p className="rounded-lg border border-ink-600 bg-ink-900 px-4 py-3 text-sm text-mute">No code snippet available.</p>;
  }
  const lines = code.split("\n");
  const first = startLine ?? 1;
  const from = flaggedFrom ?? -1;
  const to = flaggedTo ?? from;
  return (
    <div className="overflow-hidden rounded-lg border border-ink-600 bg-ink-950">
      <pre className="overflow-x-auto py-3 font-mono text-[13px] leading-6">
        <code>
          {lines.map((text, i) => {
            const n = first + i;
            const hit = n >= from && n <= to;
            return (
              <div key={i} className={`flex ${hit ? `${SEV[severity].bg}` : ""}`}>
                <span
                  className={`num w-14 shrink-0 select-none border-r px-3 text-right ${
                    hit ? `${SEV[severity].border} ${SEV[severity].text}` : "border-ink-600 text-faint"
                  }`}
                >
                  {startLine ? n : ""}
                </span>
                <span className="whitespace-pre pl-4 pr-6">{text || " "}</span>
              </div>
            );
          })}
        </code>
      </pre>
    </div>
  );
}
