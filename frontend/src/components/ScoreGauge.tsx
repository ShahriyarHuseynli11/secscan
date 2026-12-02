import { useEffect, useState } from "react";
import { scoreColor } from "../lib/format";

const R = 80;
const ARC = Math.PI * R;

export default function ScoreGauge({ score, grade }: { score: number | null; grade: string | null }) {
  const [shown, setShown] = useState(0);
  useEffect(() => {
    const id = requestAnimationFrame(() => setShown(score ?? 0));
    return () => cancelAnimationFrame(id);
  }, [score]);

  const color = scoreColor(score);
  const path = "M 20 100 A 80 80 0 0 1 180 100";
  return (
    <div className="flex flex-col items-center">
      <svg viewBox="0 0 200 122" className="w-full max-w-[260px]" role="img" aria-label={`Security score ${score ?? "unavailable"} out of 100`}>
        <path d={path} fill="none" stroke="#232934" strokeWidth="14" strokeLinecap="round" />
        <path
          d={path} fill="none" stroke={color} strokeWidth="14" strokeLinecap="round"
          strokeDasharray={ARC} strokeDashoffset={ARC * (1 - shown / 100)}
          style={{ transition: "stroke-dashoffset 1.2s cubic-bezier(.2,.7,.2,1)", filter: `drop-shadow(0 0 8px ${color}66)` }}
        />
        <text x="100" y="92" textAnchor="middle" fontSize="46" fontWeight="700" fill={color} className="num" fontFamily="'Space Grotesk Variable', sans-serif">
          {score ?? "-"}
        </text>
        <text x="100" y="112" textAnchor="middle" fontSize="11" fill="#8a93a2" fontFamily="'JetBrains Mono Variable', monospace" letterSpacing="2">
          {grade ? `GRADE ${grade}` : "NO SCORE"}
        </text>
      </svg>
    </div>
  );
}
