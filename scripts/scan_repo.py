#!/usr/bin/env python3
"""Tiny stdlib-only client for the SecScan REST API.

    python scripts/scan_repo.py https://github.com/OWASP/NodeGoat
    python scripts/scan_repo.py https://github.com/digininja/DVWA --api http://localhost:8000 --out reports/

When the server runs with SECSCAN_AUTH_MODE=on, set an API token (create one on the Tokens page
in the web UI, or via POST /api/auth/tokens):  export SECSCAN_TOKEN=sst_...   (or --token sst_...)
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path


def call(api: str, path: str, body: dict | None = None, *, token: str | None = None) -> bytes:
    base = api.rstrip("/")
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"  # bearer tokens are exempt from the browser CSRF header
    req = urllib.request.Request(
        base + path, method="POST" if body is not None else "GET",
        data=json.dumps(body).encode() if body is not None else None, headers=headers,
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.read()
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        try:
            parsed = json.loads(raw or b"{}")
            detail = parsed.get("detail", exc.reason) if isinstance(parsed, dict) else exc.reason
        except ValueError:
            detail = raw.decode("utf-8", "replace").strip()[:200] or exc.reason
        sys.exit(f"error {exc.code}: {detail}")
    except urllib.error.URLError as exc:
        sys.exit(f"cannot reach {base}: {exc.reason}")


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("url", help="public GitHub repository URL")
    ap.add_argument("--api", default="http://localhost:8000", help="SecScan base URL")
    ap.add_argument("--out", type=Path, help="directory to save json/csv/pdf reports")
    ap.add_argument("--timeout", type=int, default=600, help="seconds to wait for the scan")
    ap.add_argument("--token", default=os.environ.get("SECSCAN_TOKEN"),
                    help="API token (prefer SECSCAN_TOKEN env var to avoid process-list exposure)")
    args = ap.parse_args(argv)
    base = args.api.rstrip("/")

    scan = json.loads(call(base, "/api/scans", {"url": args.url}, token=args.token))
    scan_id = int(scan["id"])
    print(f"scan #{scan_id} started for {scan['repository']['full_name']}")
    deadline = time.time() + args.timeout
    while scan["status"] not in ("completed", "failed"):
        if time.time() > deadline:
            sys.exit("timed out waiting for the scan")
        time.sleep(2)
        scan = json.loads(call(base, f"/api/scans/{scan_id}", token=args.token))
        print(f"  status: {scan['status']:<12}", end="\r", flush=True)
    print()

    if scan["status"] == "failed":
        sys.exit(f"scan failed: {scan['error']}")

    c = scan["counts"]
    print(f"score {scan['score']}/100 (grade {scan['grade']}) | files {scan['files_scanned']} | "
          f"critical {c['critical']} high {c['high']} medium {c['medium']} low {c['low']}")
    for a in scan["analyzers"]:
        print(f"  {a['tool']:8} {a['status']:8} {a['findings']:4} findings  {a['message'] or ''}")

    top = json.loads(call(base, f"/api/scans/{scan_id}/findings?triage=open&limit=10", token=args.token))
    print("\nmost severe open findings:")
    for f in top["items"]:
        loc = f"{f['file']}:{f['line']}" if f.get("line") else f["file"]
        print(f"  [{f['severity']:8}] {f['title'][:48]:48} {loc}")

    if args.out:
        args.out.mkdir(parents=True, exist_ok=True)
        for fmt in ("json", "csv", "pdf"):
            path = args.out / f"scan-{scan_id}.{fmt}"
            path.write_bytes(call(base, f"/api/scans/{scan_id}/report.{fmt}", token=args.token))
            print(f"saved {path}")


if __name__ == "__main__":
    main()
