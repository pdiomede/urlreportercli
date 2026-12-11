from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Awaitable, Callable

import httpx

from .config import Config
from .grading import aggregate_score
from .registration import RegistrationInfo, fetch_registration
from .scanners import REGISTRY
from .scanners._retry import describe_exc
from .scanners.base import Finding, ScanResult, SEVERITY_ORDER
from .transport import CappedTransport, IPAddress, pinned_http_transport

ProgressCallback = Callable[[dict], Awaitable[None] | None]
RequestHook = Callable[[httpx.Request], Awaitable[None]]

# Ceiling on the RDAP lookup, which is awaited after the scanners and before
# the 'done' event — every second of it is a second the user waits.
REGISTRATION_TIMEOUT_SECONDS = 5.0

# Every scanner is stopped this long after `cfg.timeout_seconds`. The read
# timeout on the shared client applies per chunk, so a site that kept sending
# a byte every few seconds held a scan, and its slot, open for as long as it
# liked. SSL Labs gives up on its own at exactly `cfg.timeout_seconds` and
# returns a link-out; the margin lets that result arrive rather than racing
# it. The matching cap on how much a response may be lives in `transport`.
SCANNER_DEADLINE_GRACE_SECONDS = 20.0

# The error a scanner that ran out of time reports; `report.explain_error`
# recognises it.
SCANNER_TIMEOUT_ERROR = "Stopped after {seconds:.0f}s: the scanner did not finish in time."


@dataclass
class Report:
    url: str
    generated_at: datetime
    overall_score: int | None
    overall_grade: str
    results: list[ScanResult]
    recommendations: list[tuple[Finding, str]] = field(default_factory=list)
    config_files: list[str] = field(default_factory=list)
    total_elapsed: float | None = None
    registration: RegistrationInfo | None = None
    # Scanners that were started but had not finished when this report was
    # written: set by the incremental writers, so a report saved from an
    # interrupted or crashed scan says it is partial instead of passing for
    # a complete one.
    unfinished: list[str] = field(default_factory=list)


def _build_scanners(cfg: Config) -> list:
    scanners = []
    for key, cls in REGISTRY.items():
        if not cfg.enabled.get(key, False):
            continue
        if key == "ssl_labs":
            scanners.append(cls(use_cache=cfg.ssl_labs_use_cache, timeout_seconds=cfg.timeout_seconds))
        else:
            scanners.append(cls())
    return scanners


async def _safe_scan(scanner, url: str, client: httpx.AsyncClient,
                     logger: logging.Logger | None,
                     deadline: float | None = None) -> ScanResult:
    name = getattr(scanner, "name", scanner.__class__.__name__)
    try:
        if deadline is None:
            return await scanner.scan(url, client=client)
        return await asyncio.wait_for(scanner.scan(url, client=client), timeout=deadline)
    except asyncio.TimeoutError:
        if logger is not None:
            logger.error("Scanner '%s' stopped after %.0fs without finishing", name, deadline)
        return ScanResult(
            scanner=name, ok=False,
            error=SCANNER_TIMEOUT_ERROR.format(seconds=deadline),
        )
    except asyncio.CancelledError:
        raise
    except Exception as e:  # noqa: BLE001 - error isolation is the whole point here
        if logger is not None:
            logger.exception("Scanner '%s' raised an unexpected exception", getattr(scanner, "name", "?"))
        return ScanResult(scanner=name, ok=False, error=describe_exc(e))


async def _emit(cb: ProgressCallback | None, event: dict, logger: logging.Logger | None = None) -> None:
    """Invoke a progress callback, swallowing its own errors so a buggy
    listener can never sink a scan."""
    if cb is None:
        return
    try:
        rv = cb(event)
        if asyncio.iscoroutine(rv):
            await rv
    except Exception as e:  # noqa: BLE001
        if logger is not None:
            logger.warning("on_event callback raised: %s", describe_exc(e))


async def run_scans(
    url: str,
    cfg: Config,
    *,
    on_event: ProgressCallback | None = None,
    logger: logging.Logger | None = None,
    request_hook: RequestHook | None = None,
    block_address: Callable[[IPAddress], bool] | None = None,
) -> Report:
    """Run all enabled scanners in parallel.

    `block_address`, from the web surface only, pins every connection: a
    socket opens only to an address it returns False for (see
    `transport.PinningBackend`). The CLI passes none and connects anywhere.

    `on_event` is invoked (sync or async) with dict events:
      - {"type": "start", "scanners": [name, ...], "total": N}
      - {"type": "scanner_start", "scanner": name}
      - {"type": "scanner_done", "scanner": name, "ok": bool, "grade": str|None,
         "score": int|None, "elapsed": float, "completed": k, "total": N,
         "error": str|None, "link": str, "summary": str,
         "not_applicable": bool, "result": ScanResult}
      - {"type": "done", "total": N}
    """
    scanners = _build_scanners(cfg)
    total = len(scanners)
    run_started = time.monotonic()
    await _emit(on_event, logger=logger, event={"type": "start", "scanners": [s.name for s in scanners], "total": total})

    if not scanners:
        await _emit(on_event, logger=logger, event={"type": "done", "total": 0})
        return Report(
            url=url,
            generated_at=datetime.now(timezone.utc),
            overall_score=None,
            overall_grade="?",
            results=[],
            config_files=[str(p) for p in cfg.source_files],
            total_elapsed=round(time.monotonic() - run_started, 1),
            registration=None,
        )

    # Use cfg.timeout_seconds as the read timeout (capped to a sensible
    # window) so the user-tunable knob actually affects every scanner, not
    # just SSL Labs polling.
    read_timeout = float(min(max(cfg.timeout_seconds, 30), 300))
    timeout = httpx.Timeout(connect=10.0, read=read_timeout, write=30.0, pool=read_timeout)
    headers = {"User-Agent": cfg.user_agent}
    # request_hook fires before every outbound HTTP request, including those
    # generated by follow_redirects=True. The web surface uses this to re-check
    # SSRF on redirect targets — without it, a publicly-routable URL that 302s
    # to 169.254.169.254 would silently fetch from internal IPs.
    event_hooks = {"request": [request_hook]} if request_hook is not None else {}
    results: list[ScanResult] = []
    deadline = float(cfg.timeout_seconds) + SCANNER_DEADLINE_GRACE_SECONDS

    registration: RegistrationInfo | None = None
    # CappedTransport bounds every response body; see `transport`.
    inner = pinned_http_transport(block_address) if block_address is not None else None
    async with httpx.AsyncClient(timeout=timeout, headers=headers, event_hooks=event_hooks,
                                 transport=CappedTransport(inner)) as client:
        registration_task = asyncio.create_task(fetch_registration(url, client))
        starts: dict[asyncio.Task, tuple[str, float]] = {}
        pending: set[asyncio.Task] = set()
        try:
            for s in scanners:
                await _emit(on_event, logger=logger, event={"type": "scanner_start", "scanner": s.name})
                t = asyncio.create_task(_safe_scan(s, url, client, logger, deadline=deadline))
                starts[t] = (s.name, time.monotonic())
                pending.add(t)

            # Use asyncio.wait(FIRST_COMPLETED) instead of as_completed: the
            # latter yields wrapper coroutines, not the original Task objects,
            # so any per-task bookkeeping keyed by task identity (like our
            # `starts` map) silently breaks.
            completed = 0
            while pending:
                done, pending = await asyncio.wait(pending, return_when=asyncio.FIRST_COMPLETED)
                for task in done:
                    result = task.result()
                    completed += 1
                    results.append(result)
                    elapsed = time.monotonic() - starts[task][1]
                    if not result.ok and logger is not None:
                        logger.error(
                            "Scanner '%s' failed on %s: %s",
                            result.scanner, url, result.error,
                        )
                    await _emit(on_event, logger=logger, event={
                        "type": "scanner_done",
                        "scanner": result.scanner,
                        "ok": result.ok,
                        "grade": result.grade,
                        "score": result.score,
                        "elapsed": round(elapsed, 1),
                        "completed": completed,
                        "total": total,
                        "error": result.error,
                        "link": result.link,
                        "summary": result.summary,
                        "not_applicable": result.not_applicable,
                        # Pass the full dataclass so listeners can persist partial
                        # state (e.g. write a partial markdown report after each
                        # scanner finishes, so a server crash mid-scan still
                        # yields a downloadable report of what completed).
                        "result": result,
                    })

            # Drain the registration task while the client is still open; it must
            # never raise — fetch_registration swallows its own errors.
            #
            # Bounded, because this await sits between the last scanner and the
            # 'done' event, so whatever it costs lands directly on the user's
            # clock. A production scan of a .uk domain reported 32s when every
            # scanner had finished by 10.3s: the rest was RDAP. The card is
            # informational and the renderers already treat it as optional, so
            # a slow registry costs its own section, never the whole scan.
            try:
                registration = await asyncio.wait_for(
                    registration_task, timeout=REGISTRATION_TIMEOUT_SECONDS
                )
            except asyncio.TimeoutError:
                if logger is not None:
                    logger.warning(
                        "Registration lookup exceeded %.0fs; continuing without it",
                        REGISTRATION_TIMEOUT_SECONDS,
                    )
                registration = None
            except Exception:  # noqa: BLE001
                if logger is not None:
                    logger.exception("Registration fetch raised unexpectedly")
                registration = None
        except BaseException:
            # If the parent scan is cancelled (CLI Ctrl-C, uvicorn shutdown, or
            # a self-cancelling scanner), don't leave child tasks running against
            # an AsyncClient that is about to close.
            to_drain: list[asyncio.Task] = []
            for task in pending:
                if not task.done():
                    task.cancel()
                    to_drain.append(task)
            if not registration_task.done():
                registration_task.cancel()
                to_drain.append(registration_task)
            if to_drain:
                await asyncio.gather(*to_drain, return_exceptions=True)
            raise

    # Re-order results to match the original scanner order so reports stay stable.
    name_order = {s.name: i for i, s in enumerate(scanners)}
    results.sort(key=lambda r: name_order.get(r.scanner, 999))

    overall_score, overall_grade = aggregate_score(results)
    recommendations = _prioritize(results)

    # Emit the registration payload before 'done' so listeners can persist it
    # alongside the final scanner state. Fired even when registration is None
    # so listeners can clear any stale value.
    await _emit(on_event, logger=logger, event={"type": "registration", "registration": registration})
    await _emit(on_event, logger=logger, event={"type": "done", "total": total})

    return Report(
        url=url,
        generated_at=datetime.now(timezone.utc),
        overall_score=overall_score,
        overall_grade=overall_grade,
        results=results,
        recommendations=recommendations,
        config_files=[str(p) for p in cfg.source_files],
        total_elapsed=round(time.monotonic() - run_started, 1),
        registration=registration,
    )


def _prioritize(results: list[ScanResult]) -> list[tuple[Finding, str]]:
    """Flatten findings, sort by severity then scanner, dedupe by lowercased title.

    Order matters, and this used to do it backwards: it deduped first, in
    scanner-registration order, then sorted. Because dedupe keeps the *first*
    occurrence, the survivor of a duplicated title was whichever scanner
    happened to sit earlier in REGISTRY — so a `critical` reported by a later
    scanner was discarded in favour of a `low` with the same title, and the
    "Top recommendations" list silently understated the problem. Sorting first
    makes the survivor the most severe occurrence, which is what the docstring
    has always claimed and what a prioritised list is for.

    With no duplicate titles the two orders produce identical output, so this
    changes nothing for the scanners as they stand today — no two of them
    currently emit the same title. It matters the moment one does.

    Informational findings are left out. They confirm what is already right
    ("SPF policy is hardfail", "RPKI-valid: …"), so on a well-run site the
    list was eleven confirmations under one real item, all headed "Top
    recommendations". They stay in each scanner's own section.
    """
    flat: list[tuple[Finding, str]] = []
    for r in results:
        for f in r.findings:
            if f.severity == "info":
                continue
            flat.append((f, r.scanner))

    flat.sort(key=lambda pair: (SEVERITY_ORDER.get(pair[0].severity, 99), pair[1]))

    seen: set[str] = set()
    unique: list[tuple[Finding, str]] = []
    for f, scanner in flat:
        key = f.title.strip().lower()
        if key in seen:
            continue
        seen.add(key)
        unique.append((f, scanner))

    return unique
