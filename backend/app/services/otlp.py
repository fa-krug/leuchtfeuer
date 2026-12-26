"""OTLP log ingest: error records of running applications become ``bug`` problems, one per error pattern.

* Records are OTLP/HTTP JSON (``ExportLogsServiceRequest``). The resource's ``service.name`` maps them to the
  project that lists it in ``services`` (exactly, or ``<prefix>/*``); records of other services are counted per
  name (:class:`UnknownService`) and dropped.
* Only errors are kept: ``severityNumber`` ≥ 17 (ERROR), ``severityText`` ERROR/FATAL/CRITICAL, or exception
  attributes (``exception.type``, ``exception.message``, ``exception.stacktrace``).
* A pattern is the fingerprint of service, exception type, normalized message and the top frames of the
  application's own code without line numbers. The message is normalized (:func:`normalize`): URLs keep only scheme,
  host and port (``https://example.com/<path>``), e-mail addresses become ``<email>``, absolute file paths
  ``<path>``, and numbers, UUIDs, hex ids, quoted values, timestamps and IP addresses are replaced. Without
  exception attributes, a multi-line body is read as a stack trace (Python, Java, JavaScript, Go).
* An error with an exception (``exception.*`` attributes) or a stack trace raises a ``bug`` event as soon as its
  pattern is new. A **plain error line** (neither) is counted silently (:class:`~app.models.LogPattern`) until the
  same pattern occurred :data:`PLAIN_THRESHOLD` times within :data:`PLAIN_WINDOW`; then it becomes a problem and an
  event. A known pattern only counts (and comes back as an event when it was fixed; a plain one again only after
  the threshold).
* A pattern counts as fixed when it was not seen for a day (:data:`VERSION_QUIET`) since its service started
  logging with a new ``service.version`` (:class:`~app.models.ServiceVersion`), or, as a fallback, when it stayed
  quiet for :data:`QUIET_DAYS` (worker job ``bugs_quiet``).
* Messages and stack traces are masked (:func:`masking.mask`) before anything is stored.
"""

from __future__ import annotations

import hashlib
import re
import uuid
from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import delete, func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app.core.db import utcnow
from app.core.masking import head, mask
from app.models import LogPattern, Problem, Project, Repository, ServiceVersion, UnknownService
from app.services import problems

#: Log records per request at most.
MAX_RECORDS = 10_000
#: New patterns (events) per request at most; further new patterns of the request are dropped and counted.
MAX_NEW_PATTERNS = 20
#: Distinct unknown service names counted at most.
MAX_UNKNOWN_SERVICES = 1_000
MESSAGE = 2_000
STACKTRACE = 8_000
#: In-app frames that make up a pattern.
FRAMES = 3
#: A bug pattern not seen for this many days counts as fixed.
QUIET_DAYS = 7
#: A plain error line becomes a bug once its pattern occurred this often within :data:`PLAIN_WINDOW`.
PLAIN_THRESHOLD = 3
PLAIN_WINDOW = timedelta(hours=24)
#: Plain patterns counted silently per project at most; further new ones are dropped and counted.
MAX_PENDING_PATTERNS = 2_000
#: A bug pattern not seen for this long since its service's new version started counts as fixed.
VERSION_QUIET = timedelta(hours=24)
ERROR_TEXTS = {"ERROR", "FATAL", "CRITICAL", "ALERT", "EMERGENCY", "PANIC", "SEVERE"}
EXCEPTION_KEYS = ("exception.type", "exception.message", "exception.stacktrace")

_UUID = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
_TIME = re.compile(
    r"\b\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:[.,]\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?)?\b"
    r"|\b\d{2}:\d{2}:\d{2}(?:[.,]\d+)?\b"
)
#: ``scheme://[user@]host[:port]`` and the rest of the URL (path, query, fragment), which is dropped.
_URL = re.compile(
    r"\b([A-Za-z][A-Za-z0-9+.-]*)://(?:[^\s/?#@'\"<>`]*@)?([A-Za-z0-9._~%-]+|\[[0-9A-Fa-f:.]+\])(:\d{1,5})?"
    r"([/?#][^\s'\"<>`]*?)?(?=[.,;:!?)\]]*(?:\s|$|['\"<>`]))"
)
_EMAIL = re.compile(r"(?<![\w.+-])[\w.+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\b")
#: Absolute paths: ``/var/lib/app/x.db`` (two segments at least), ``C:\\data\\x.txt``.
_PATH = re.compile(r"(?<![\w.:/~<>-])(?:/[\w.@%+~-]+){2,}/?|\b[A-Za-z]:\\[^\s'\"<>`]*")
_KEEP = re.compile("\x01([a-z]+)\x01")
_QUOTED = re.compile(r"\"[^\"\n]*\"|'[^'\n]*'|`[^`\n]*`")
_HEX = re.compile(r"\b0x[0-9a-fA-F]+\b|\b(?=[0-9a-fA-F]*\d)(?=[0-9a-fA-F]*[a-fA-F])[0-9a-fA-F]{8,}\b")
_IP = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b")
_NUMBER = re.compile(r"(?<![A-Za-z_])[-+]?\d+(?:\.\d+)?")
#: ``ValueError: message``, ``java.lang.IllegalStateException: message``, ``panic: message``.
_EXC_LINE = re.compile(
    r"^(?:Exception in thread \"[^\"]*\" )?((?:[A-Za-z_$][\w$]*\.)*[A-Z_$][\w$]*(?:Error|Exception|Exit|Interrupt|"
    r"Fault|Failure|Warning|Throwable)|panic|fatal error|Uncaught [A-Z]\w*)(?::\s?(.*))?$"
)
_PY_FRAME = re.compile(r'^\s*File "([^"]+)", line \d+, in (\S+)')
_JS_FRAME = re.compile(r"^\s*at (?:(?:async )?([^\s(]+) \()?((?:file://)?[^\s()]+?):\d+(?::\d+)?\)?\s*$")
_JAVA_FRAME = re.compile(r"^\s*at ([\w$.<>/]+)\.([\w$<>]+)\(([^:)]*)(?::\d+)?\)")
_GO_FILE = re.compile(r"^\s+(\S+\.go):\d+")
#: Frames outside the application's own code: libraries, runtimes, the standard library.
_LIBRARY = re.compile(
    r"site-packages|dist-packages|node_modules|/usr/(?:local/)?lib/|<frozen|^node:|^internal/|/go/pkg/mod/|"
    r"/usr/local/go/src/|^runtime/|^(?:java|javax|jdk|sun|kotlin|scala|org\.springframework|io\.netty)\.|"
    r"/lib/python\d|\\lib\\"
)


@dataclass
class ErrorRecord:
    service: str
    version: str | None
    exception_type: str
    message: str
    stacktrace: str
    frames: list[str] = field(default_factory=list)
    #: Neither exception attributes nor a stack trace: raised only after :data:`PLAIN_THRESHOLD` occurrences.
    plain: bool = False

    @property
    def normalized(self) -> str:
        return normalize(self.message)

    @property
    def fingerprint(self) -> str:
        raw = "\0".join([self.service, self.exception_type, self.normalized, *self.frames])
        return hashlib.sha256(raw.encode()).hexdigest()


@dataclass
class Stats:
    received: int = 0
    errors: int = 0
    unknown_service: int = 0
    patterns_new: int = 0
    patterns_known: int = 0
    patterns_dropped: int = 0
    #: Plain error lines counted silently (their pattern is below the threshold).
    patterns_pending: int = 0
    unknown_names: set[str] = field(default_factory=set)


# --- OTLP JSON ------------------------------------------------------------------------------------------------
def any_value(value: Any) -> Any:
    """An OTLP ``AnyValue`` as a Python value."""
    if not isinstance(value, dict):
        return value
    for key in ("stringValue", "boolValue", "doubleValue"):
        if key in value:
            return value[key]
    if "intValue" in value:
        try:
            return int(value["intValue"])
        except (TypeError, ValueError):
            return value["intValue"]
    if "arrayValue" in value:
        return [any_value(v) for v in (value["arrayValue"] or {}).get("values") or []]
    if "kvlistValue" in value:
        return attributes((value["kvlistValue"] or {}).get("values") or [])
    if "bytesValue" in value:
        return "<bytes>"
    return None


def attributes(items: Any) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for kv in items if isinstance(items, list) else []:
        if isinstance(kv, dict) and isinstance(kv.get("key"), str):
            out[kv["key"]] = any_value(kv.get("value"))
    return out


def records(doc: dict[str, Any]) -> Iterator[tuple[dict[str, Any], dict[str, Any]]]:
    """``(resource attributes, log record)`` of every record of an ``ExportLogsServiceRequest``."""
    for rl in doc.get("resourceLogs") or []:
        if not isinstance(rl, dict):
            continue
        resource = attributes((rl.get("resource") or {}).get("attributes"))
        for sl in rl.get("scopeLogs") or rl.get("instrumentationLibraryLogs") or []:
            for rec in (sl or {}).get("logRecords") or []:
                if isinstance(rec, dict):
                    yield resource, rec


def is_error(rec: dict[str, Any], attrs: dict[str, Any]) -> bool:
    try:
        number = int(rec.get("severityNumber") or 0)
    except (TypeError, ValueError):
        number = 0
    text = str(rec.get("severityText") or "").strip().upper()
    return number >= 17 or text in ERROR_TEXTS or any(attrs.get(k) for k in EXCEPTION_KEYS)


def _body_text(body: Any) -> str:
    value = any_value(body)
    if isinstance(value, dict):
        for key in ("message", "msg", "error", "err"):
            if isinstance(value.get(key), str):
                return value[key]
        return " ".join(f"{k}={v}" for k, v in value.items())
    return "" if value is None else str(value)


# --- patterns -------------------------------------------------------------------------------------------------
def _letters(n: int) -> str:
    out = ""
    while True:
        out = chr(97 + n % 26) + out
        n = n // 26 - 1
        if n < 0:
            return out


def _url(m: re.Match[str]) -> str:
    scheme, host, port, rest = m.group(1).lower(), m.group(2).lower(), m.group(3) or "", m.group(4) or ""
    return f"{scheme}://{host}{port}" + ("/<path>" if rest.strip("/") else "")


def normalize(message: str) -> str:
    """The message without what varies between occurrences of the same error: URLs keep scheme, host and port
    (``https://example.com/<path>``), e-mail addresses, absolute paths, UUIDs, timestamps, quoted values, IP
    addresses, hex ids and numbers are replaced."""
    text = message.strip().splitlines()[0] if message.strip() else ""
    kept: list[str] = []

    def keep(m: re.Match[str]) -> str:  # the normalized URL is safe from the replacements below
        kept.append(_url(m))
        return f"\x01{_letters(len(kept) - 1)}\x01"

    text = _URL.sub(keep, text.replace("\x01", ""))
    text = _EMAIL.sub("<email>", text)
    text = _PATH.sub("<path>", text)
    text = _UUID.sub("<uuid>", text)
    text = _TIME.sub("<time>", text)
    text = _QUOTED.sub("<str>", text)
    text = _IP.sub("<ip>", text)
    text = _HEX.sub("<hex>", text)
    text = _NUMBER.sub("<n>", text)
    text = _KEEP.sub(lambda m: kept[_index(m.group(1))], text)
    return " ".join(text.split())[:500]


def _index(letters: str) -> int:
    n = 0
    for c in letters:
        n = n * 26 + (ord(c) - 96)
    return n - 1


def _frame(file: str, func_name: str) -> str:
    parts = [p for p in re.split(r"[\\/]", file.removeprefix("file://")) if p]
    return f"{'/'.join(parts[-2:])}:{func_name or '?'}"


def is_trace(text: str) -> bool:
    """Whether the text has at least one stack frame (Python, Java, JavaScript, Go)."""
    lines = text.splitlines()
    return any(
        _PY_FRAME.match(line) or _JAVA_FRAME.match(line) or _JS_FRAME.match(line) or (i > 0 and _GO_FILE.match(line))
        for i, line in enumerate(lines)
    )


def frames(stacktrace: str) -> list[str]:
    """The innermost in-app frames of a stack trace (``dir/file:function``, no line numbers)."""
    lines = stacktrace.splitlines()
    found: list[tuple[str, str]] = []
    python = False
    for i, line in enumerate(lines):
        if m := _PY_FRAME.match(line):
            python = True
            found.append((m.group(1), m.group(2)))
        elif m := _JAVA_FRAME.match(line):
            found.append((m.group(1), m.group(2)))  # the class (packages are its path) and the method
        elif m := _JS_FRAME.match(line):
            found.append((m.group(2), m.group(1) or ""))
        elif (m := _GO_FILE.match(line)) and i > 0:
            found.append((m.group(1), lines[i - 1].strip().split("(", 1)[0]))
    if python:  # Python prints the innermost frame last
        found.reverse()
    own = [(f, fn) for f, fn in found if not _LIBRARY.search(f) and not _LIBRARY.search(fn)]
    return [_frame(f, fn) for f, fn in own[:FRAMES]]


def parse_trace(text: str) -> tuple[str | None, str | None]:
    """Exception type and message from a stack trace (the last exception line of a Python traceback, else the
    first one)."""
    candidates = [m for line in text.splitlines() if (m := _EXC_LINE.match(line.strip()))]
    if not candidates:
        return None, None
    m = candidates[-1] if "Traceback (most recent call last)" in text else candidates[0]
    return m.group(1), (m.group(2) or "").strip()


def to_error(resource: dict[str, Any], rec: dict[str, Any], attrs: dict[str, Any]) -> ErrorRecord:
    service = str(resource.get("service.name") or "").strip()[:255]
    version = resource.get("service.version")
    body = _body_text(rec.get("body"))
    stack = str(attrs.get("exception.stacktrace") or "")
    exc_type = str(attrs.get("exception.type") or "")
    message = str(attrs.get("exception.message") or "")
    if not stack and "\n" in body.strip():
        stack = body
    if not exc_type or not message:
        parsed_type, parsed_message = parse_trace(stack or body)
        exc_type = exc_type or parsed_type or ""
        message = message or parsed_message or ""
    if not message:
        message = body.strip().splitlines()[0] if body.strip() else ""
    plain = not any(attrs.get(k) for k in EXCEPTION_KEYS) and not (stack and is_trace(stack))
    if not exc_type:
        exc_type = str(rec.get("severityText") or "ERROR").strip().upper() or "ERROR"
    return ErrorRecord(
        service=service,
        version=str(version)[:100] if version else None,
        exception_type=exc_type[:200],
        message=head(mask(message.strip()), MESSAGE),
        stacktrace=head(mask(stack.strip()), STACKTRACE) if stack.strip() else "",
        frames=frames(stack),
        plain=plain,
    )


# --- services -------------------------------------------------------------------------------------------------
def service_map(db: Session) -> tuple[dict[str, uuid.UUID], list[tuple[str, uuid.UUID]]]:
    """Exact service names and ``prefix/*`` patterns of every project."""
    exact: dict[str, uuid.UUID] = {}
    prefixes: list[tuple[str, uuid.UUID]] = []
    for pid, services in db.execute(select(Project.id, Project.services)):
        for name in services or []:
            if name.endswith("/*"):
                prefixes.append((name[:-1], pid))
            else:
                exact[name] = pid
    prefixes.sort(key=lambda p: -len(p[0]))
    return exact, prefixes


def project_of(service: str, exact: dict[str, uuid.UUID], prefixes: list[tuple[str, uuid.UUID]]) -> uuid.UUID | None:
    if service in exact:
        return exact[service]
    return next((pid for prefix, pid in prefixes if service.startswith(prefix)), None)


def _count_unknown(db: Session, counts: dict[str, int]) -> None:
    now = utcnow()
    known = db.scalar(select(func.count()).select_from(UnknownService)) or 0
    for name, n in sorted(counts.items()):
        exists = db.get(UnknownService, name) is not None
        if not exists and known >= MAX_UNKNOWN_SERVICES:
            continue
        stmt = pg_insert(UnknownService).values(service=name, records=n, first_seen_at=now, last_seen_at=now)
        db.execute(
            stmt.on_conflict_do_update(
                index_elements=["service"], set_={"records": UnknownService.records + n, "last_seen_at": now}
            )
        )
        known += 0 if exists else 1


# --- ingest ---------------------------------------------------------------------------------------------------
def ingest(db: Session, doc: dict[str, Any]) -> Stats:
    """Store the error records of an export request as bug problems."""
    stats = Stats()
    exact, prefixes = service_map(db)
    unknown: dict[str, int] = defaultdict(int)
    groups: dict[tuple[uuid.UUID, str], list[ErrorRecord]] = defaultdict(list)
    versions: dict[tuple[uuid.UUID, str], str] = {}
    for resource, rec in records(doc):
        stats.received += 1
        if stats.received > MAX_RECORDS:
            break
        service = str(resource.get("service.name") or "").strip()[:255]
        pid = project_of(service, exact, prefixes) if service else None
        version = resource.get("service.version")
        if pid is not None and version:
            versions[(pid, service)] = str(version)[:100]
        attrs = attributes(rec.get("attributes"))
        if not is_error(rec, attrs):
            continue
        stats.errors += 1
        if pid is None:
            stats.unknown_service += 1
            unknown[service or "(no service.name)"] += 1
            continue
        err = to_error(resource, rec, attrs)
        groups[(pid, err.fingerprint)].append(err)
    stats.unknown_names = set(unknown)
    if unknown:
        _count_unknown(db, unknown)
    now = utcnow()
    for (pid, fp), errs in groups.items():
        _pattern(db, stats, pid, fp, errs, now)
    if versions:
        _track_versions(db, versions, now)
        fixed_by_version(db, project_ids={pid for pid, _ in versions})
    return stats


def _details(sample: ErrorRecord, fp: str, first_seen: datetime, now: datetime, count: int) -> dict[str, Any]:
    return {
        "service": sample.service,
        "version": sample.version,
        "exception_type": sample.exception_type,
        "message": sample.message,
        "normalized": sample.normalized,
        "stacktrace": sample.stacktrace,
        "frames": sample.frames,
        "fingerprint": fp,
        "first_seen": first_seen.isoformat(timespec="seconds"),
        "last_seen": now.isoformat(timespec="seconds"),
        "count": count,
    }


def _pattern(db: Session, stats: Stats, pid: uuid.UUID, fp: str, errs: list[ErrorRecord], now: datetime) -> None:
    """Report one pattern of the request: at once, or (a plain error line that would raise an event) only when it
    reached the threshold."""
    sample = errs[-1]
    key = f"bug:{sample.service[:100]}:{fp[:32]}"
    existing = problems.get(db, pid, key)
    first_seen = existing.first_seen_at if existing is not None else now
    count = len(errs)
    pending: LogPattern | None = None
    if all(e.plain for e in errs) and (existing is None or existing.state == "fixed"):
        pending = _count_plain(db, stats, pid, key, sample, fp, count, now)
        if pending is None or len(pending.recent) < PLAIN_THRESHOLD:
            return
        count = pending.occurrences
        if existing is None:
            first_seen = pending.first_seen_at
    if existing is None and stats.patterns_new >= MAX_NEW_PATTERNS:
        stats.patterns_dropped += 1
        return  # a pending pattern stays counted and is raised by a later request
    total = (existing.occurrences if existing is not None else 0) + count
    problems.report(
        db,
        problems.Report(
            project_id=pid,
            type="bug",
            key=key,
            items=[fp],
            details=_details(sample, fp, first_seen, now, total),
            repository_id=_single_repository(db, pid),
            count=count,
        ),
    )
    if pending is not None:
        db.delete(pending)
    if existing is None:
        stats.patterns_new += 1
    else:
        stats.patterns_known += 1


def _count_plain(
    db: Session, stats: Stats, pid: uuid.UUID, key: str, sample: ErrorRecord, fp: str, n: int, now: datetime
) -> LogPattern | None:
    """Count a plain error line's pattern silently; None when the project already counts too many patterns."""
    row = db.scalar(select(LogPattern).where(LogPattern.project_id == pid, LogPattern.key == key).with_for_update())
    if row is None:
        pending = db.scalar(select(func.count()).select_from(LogPattern).where(LogPattern.project_id == pid)) or 0
        if pending >= MAX_PENDING_PATTERNS:
            stats.patterns_dropped += 1
            return None
        db.execute(
            pg_insert(LogPattern)
            .values(
                project_id=pid,
                key=key,
                service=sample.service,
                details={},
                recent=[],
                occurrences=0,
                first_seen_at=now,
                last_seen_at=now,
            )
            .on_conflict_do_nothing(index_elements=["project_id", "key"])
        )
        row = db.scalar(
            select(LogPattern)
            .where(LogPattern.project_id == pid, LogPattern.key == key)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        assert row is not None
    cutoff = now - PLAIN_WINDOW
    recent = [t for t in row.recent or [] if datetime.fromisoformat(t) > cutoff]
    recent += [now.isoformat()] * min(n, PLAIN_THRESHOLD)
    row.recent = recent[-PLAIN_THRESHOLD:]
    row.occurrences += n
    row.last_seen_at = now
    row.details = _details(sample, fp, row.first_seen_at, now, row.occurrences)
    if len(row.recent) < PLAIN_THRESHOLD:
        stats.patterns_pending += 1
    db.flush()
    return row


def _single_repository(db: Session, project_id: uuid.UUID) -> uuid.UUID | None:
    """The project's repository when it has exactly one (the bug's code is there)."""
    ids = list(db.scalars(select(Repository.id).where(Repository.project_id == project_id).limit(2)))
    return ids[0] if len(ids) == 1 else None


# --- fixed ----------------------------------------------------------------------------------------------------
def _track_versions(db: Session, versions: dict[tuple[uuid.UUID, str], str], now: datetime) -> None:
    """Remember each service's current ``service.version`` and since when (a change starts the clock)."""
    for (pid, service), version in sorted(versions.items()):
        db.execute(
            pg_insert(ServiceVersion)
            .values(project_id=pid, service=service, version=version, version_seen_at=now, last_seen_at=now)
            .on_conflict_do_nothing(index_elements=["project_id", "service"])
        )
        row = db.scalar(
            select(ServiceVersion)
            .where(ServiceVersion.project_id == pid, ServiceVersion.service == service)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        assert row is not None
        if row.version != version:
            row.previous_version = row.version
            row.version = version
            row.version_seen_at = now
        row.last_seen_at = now
    db.flush()


def fixed_by_version(db: Session, *, project_ids: set[uuid.UUID] | None = None) -> int:
    """Open bug patterns of a service not seen for :data:`VERSION_QUIET` since the service's new version started
    count as fixed (``not seen since version X``); returns how many."""
    now = utcnow()
    q = select(ServiceVersion).where(
        ServiceVersion.previous_version.is_not(None), ServiceVersion.version_seen_at <= now - VERSION_QUIET
    )
    if project_ids is not None:
        q = q.where(ServiceVersion.project_id.in_(project_ids))
    n = 0
    for sv in list(db.scalars(q)):
        for p in db.scalars(
            select(Problem).where(
                Problem.project_id == sv.project_id,
                Problem.type == "bug",
                Problem.state == "open",
                Problem.details["service"].as_string() == sv.service,
                Problem.last_seen_at < sv.version_seen_at,
            )
        ):
            n += problems.resolve(db, p, resolution=f"not seen since version {sv.version}")
    return n


def quiet(db: Session, days: int = QUIET_DAYS) -> int:
    """Open bug patterns not seen since their service's new version (a day) or for ``days`` count as fixed;
    returns how many. Plain patterns that left the window are forgotten."""
    n = fixed_by_version(db)
    cutoff = utcnow() - timedelta(days=days)
    for p in db.scalars(
        select(Problem).where(Problem.type == "bug", Problem.state == "open", Problem.last_seen_at < cutoff)
    ):
        problems.resolve(db, p, resolution=f"not seen for {days} days")
        n += 1
    db.execute(delete(LogPattern).where(LogPattern.last_seen_at < utcnow() - PLAIN_WINDOW))
    return n
