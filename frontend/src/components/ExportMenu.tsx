import { useState } from "react";
import { api } from "../api/client";
import { errorMessage } from "../lib/hooks";

const FORMATS = ["json", "csv", "pdf"] as const;
type Format = (typeof FORMATS)[number];

export default function ExportMenu({ scanId }: { scanId: number }) {
  const [busy, setBusy] = useState<Format | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function download(fmt: Format) {
    setBusy(fmt);
    setError(null);
    try {
      await api.downloadReport(scanId, fmt);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(null);
    }
  }

  return (
    <div className="flex flex-col items-end gap-1.5">
      <div className="flex items-center gap-2" role="group" aria-label="Export report">
        <span className="label mr-1 hidden sm:inline">Export</span>
        {FORMATS.map((fmt) => (
          <button
            key={fmt} type="button" disabled={busy !== null} onClick={() => void download(fmt)}
            className="btn !px-3 !py-1.5 font-mono text-xs uppercase tracking-wider"
          >
            {busy === fmt ? "…" : fmt}
          </button>
        ))}
      </div>
      {error && <p role="alert" className="text-xs text-sev-critical">{error}</p>}
    </div>
  );
}
