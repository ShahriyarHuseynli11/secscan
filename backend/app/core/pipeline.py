"""Scan pipeline: clone -> detect languages -> run analyzers -> normalize -> score -> store.

``run_scan`` is the only entry point the API calls (via FastAPI BackgroundTasks). To move to
Celery later, decorate a thin wrapper around it - nothing else needs to change.
Never executes code from the scanned repository.
"""
from __future__ import annotations

import logging
import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Callable, ContextManager, Sequence

from app.analyzers import default_analyzers
from app.analyzers.base import AnalysisContext, Analyzer, AnalyzerResult, run_analyzer
from app.config import Settings, get_settings
from app.core.cloner import CloneError, CloneResult, cloned_repo
from app.core.correlate import correlate
from app.core.language_detect import detect_languages
from app.core.policy import Policy, describe_dropped
from app.core.scoring import compute_score
from app.core.url_validator import ParsedRepo
from app.db import crud
from app.db.models import ScanStatus, utcnow
from app.db.session import session_scope
from app.normalizer.context import apply_context_adjustments
from app.normalizer.schema import NormalizedFinding

log = logging.getLogger(__name__)

MAX_FINDINGS_PER_SCAN = 5000
CloneFn = Callable[[ParsedRepo, Settings], ContextManager[CloneResult]]

_slots: threading.BoundedSemaphore | None = None
_slots_limit: int | None = None
_slots_lock = threading.Lock()
_executor: ThreadPoolExecutor | None = None
_executor_limit: int | None = None
_executor_lock = threading.Lock()


def _scan_slots(settings: Settings) -> threading.BoundedSemaphore:
    """Limits concurrent scans; extra scans wait in the 'queued' state."""
    global _slots, _slots_limit
    limit = max(1, settings.max_concurrent_scans)
    with _slots_lock:
        if _slots is None or _slots_limit != limit:
            _slots = threading.BoundedSemaphore(limit)
            _slots_limit = limit
        return _slots


def _scan_executor(settings: Settings) -> ThreadPoolExecutor:
    """Dedicated worker pool so queued scans never occupy FastAPI/AnyIO HTTP request threads."""
    global _executor, _executor_limit
    limit = max(1, settings.max_concurrent_scans)
    with _executor_lock:
        if _executor is None or _executor_limit != limit:
            if _executor is not None:
                _executor.shutdown(wait=False)
            _executor = ThreadPoolExecutor(max_workers=limit, thread_name_prefix="scan-worker")
            _executor_limit = limit
        return _executor


def submit_scan(scan_id: int, parsed: ParsedRepo, settings: Settings | None = None) -> None:
    """Enqueue ``run_scan`` on the dedicated bounded scan pool (non-blocking for HTTP workers)."""
    settings = settings or get_settings()
    _scan_executor(settings).submit(run_scan, scan_id, parsed, settings=settings)


def shutdown_executor() -> None:
    global _executor, _executor_limit
    with _executor_lock:
        if _executor is not None:
            _executor.shutdown(wait=False, cancel_futures=True)
            _executor = None
            _executor_limit = None


def merge_findings(results: Sequence[AnalyzerResult]) -> list[NormalizedFinding]:
    """Flatten, drop exact duplicates (same tool/rule/location) and sort worst-first."""
    seen: set[tuple] = set()
    merged: list[NormalizedFinding] = []
    for res in results:
        for f in res.findings:
            key = (f.tool, f.rule_id, f.file, f.line, f.end_line, f.fingerprint)
            if key in seen:
                continue
            seen.add(key)
            merged.append(f)
    merged.sort(key=lambda f: (-f.severity.rank, f.file, f.line or 0, f.rule_id))
    return merged


def _analyzer_summary(res: AnalyzerResult) -> dict:
    return {
        "tool": res.tool, "status": res.status, "message": res.message,
        "duration_seconds": round(res.duration_seconds, 2), "findings": len(res.findings),
    }


def run_analyzers(analyzers: Sequence[Analyzer], ctx: AnalysisContext) -> list[AnalyzerResult]:
    """Run analyzers concurrently (they are subprocess / network bound); keep input order."""
    with ThreadPoolExecutor(max_workers=max(1, len(analyzers)), thread_name_prefix="analyzer") as pool:
        return list(pool.map(lambda a: run_analyzer(a, ctx), analyzers))


def run_scan(
    scan_id: int,
    parsed: ParsedRepo,
    *,
    settings: Settings | None = None,
    analyzers: Sequence[Analyzer] | None = None,
    clone_fn: CloneFn | None = None,
) -> None:
    """Execute a whole scan. Never raises: failures are recorded on the scan row."""
    settings = settings or get_settings()
    analyzers = list(analyzers) if analyzers is not None else default_analyzers()
    clone_fn = clone_fn or cloned_repo

    with _scan_slots(settings):
        try:
            _execute(scan_id, parsed, settings, analyzers, clone_fn)
        except CloneError as exc:
            log.info("Scan %s failed while cloning %s: %s", scan_id, parsed.full_name, exc)
            _fail(scan_id, str(exc))
        except Exception:  # noqa: BLE001 - details go to the log, not to the user
            log.exception("Scan %s crashed", scan_id)
            _fail(scan_id, "Internal error while scanning this repository.")


def _fail(scan_id: int, message: str) -> None:
    try:
        with session_scope() as db:
            crud.mark_scan_failed(db, scan_id, message)
    except Exception:  # noqa: BLE001
        log.exception("Could not record failure of scan %s", scan_id)


def _execute(scan_id: int, parsed: ParsedRepo, settings: Settings, analyzers: list[Analyzer],
             clone_fn: CloneFn) -> None:
    with session_scope() as db:
        crud.update_scan(db, scan_id, status=ScanStatus.CLONING.value, started_at=utcnow())

    with clone_fn(parsed, settings) as clone:
        with session_scope() as db:
            crud.update_scan(db, scan_id, status=ScanStatus.ANALYZING.value, commit_sha=clone.commit_sha,
                             branch=clone.branch, size_bytes=clone.size_bytes)

        languages = detect_languages(clone.path, max_files=settings.max_files)
        ctx = AnalysisContext(root=clone.path, languages=languages, settings=settings)
        results = run_analyzers(analyzers, ctx)
        # The clone directory is deleted when this `with` block exits (even on error).

    summaries = [_analyzer_summary(r) for r in results]
    if languages.truncated:
        summaries.append({
            "tool": "pipeline", "status": "ok", "duration_seconds": 0, "findings": 0,
            "message": f"Repository hit the {settings.max_files:,}-file scan limit; results may be incomplete.",
        })
    ran = [r for r in results if r.status != "skipped"]
    external_ran = [r for r in ran if r.tool != "secrets"]
    secrets_hits = sum(len(r.findings) for r in ran if r.tool == "secrets")
    if (ran and all(r.status == "error" for r in ran)) or (
        external_ran and all(r.status == "error" for r in external_ran) and secrets_hits == 0
    ):
        failed = [r for r in ran if r.status == "error"]
        reasons = "; ".join(f"{r.tool}: {r.message}" for r in failed)
        _fail(scan_id, f"All analyzers failed. {reasons}")
        return

    policy = Policy.from_settings(settings)
    findings = merge_findings(results)
    findings, dropped_rules = policy.filter_rules(findings)  # operator allow / deny lists
    findings, merged_away = correlate(findings)  # same issue from several tools -> one finding
    if merged_away:
        summaries.append({
            "tool": "correlation", "status": "ok", "duration_seconds": 0, "findings": 0,
            "message": f"Merged {merged_away} duplicate finding(s) that more than one tool reported.",
        })
    apply_context_adjustments(findings)  # tags -> confidence; must run before scoring
    findings, dropped_levels = policy.filter_levels(findings)  # min severity / confidence (after adjustment)
    policy_note = describe_dropped(dropped_rules, dropped_levels)
    if policy_note:
        summaries.append({"tool": "policy", "status": "ok", "message": policy_note, "duration_seconds": 0, "findings": 0})
    if len(findings) > MAX_FINDINGS_PER_SCAN:
        summaries.append({
            "tool": "pipeline", "status": "ok", "duration_seconds": 0, "findings": 0,
            "message": f"Showing the {MAX_FINDINGS_PER_SCAN} most severe of {len(findings)} findings.",
        })
        findings = findings[:MAX_FINDINGS_PER_SCAN]

    score = compute_score(((f.severity.value, f.confidence) for f in findings), languages.total_lines)
    with session_scope() as db:
        crud.save_results(
            db, scan_id, findings,
            files_scanned=languages.files_scanned, total_lines=languages.total_lines,
            size_bytes=clone.size_bytes, languages=languages.languages,
            analyzer_results=summaries, score=score, policy=policy.snapshot(),
        )
