"""Coverage (Cobertura, LCOV, Go cover profiles) and JUnit parsing."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from xml.etree import ElementTree as ET


def _safe_xml(content: str) -> ET.Element:
    if "<!DOCTYPE" in content or "<!ENTITY" in content:
        raise ValueError("DTDs and entities are not allowed in uploaded XML")
    return ET.fromstring(content)  # noqa: S314 - DTD/entities rejected above


@dataclass
class CoverageData:
    # file -> line -> hits
    lines: dict[str, dict[int, int]] = field(default_factory=dict)

    def add(self, path: str, line: int, hits: int) -> None:
        f = self.lines.setdefault(_norm(path), {})
        f[line] = max(f.get(line, 0), hits)

    def merge(self, other: CoverageData) -> None:
        for path, lines in other.lines.items():
            for ln, hits in lines.items():
                self.add(path, ln, hits)

    def overall(self) -> float | None:
        total = sum(len(v) for v in self.lines.values())
        if total == 0:
            return None
        covered = sum(1 for v in self.lines.values() for h in v.values() if h > 0)
        return round(100.0 * covered / total, 2)

    def changed(self, changed_lines: dict[str, list[list[int]]]) -> float | None:
        total = covered = 0
        index = {k: v for k, v in self.lines.items()}
        for path, ranges in changed_lines.items():
            cov = index.get(_norm(path)) or _suffix_lookup(index, _norm(path))
            if cov is None:
                continue
            for start, end in ranges:
                for ln in range(start, end + 1):
                    if ln in cov:  # only executable lines count
                        total += 1
                        covered += cov[ln] > 0
        if total == 0:
            return None
        return round(100.0 * covered / total, 2)


def _norm(path: str) -> str:
    path = path.replace("\\", "/")
    while path.startswith("./"):
        path = path[2:]
    return path.lstrip("/")


def _suffix_lookup(index: dict[str, dict[int, int]], path: str) -> dict[int, int] | None:
    for k, v in index.items():
        if k.endswith("/" + path) or path.endswith("/" + k):
            return v
    return None


def parse_cobertura(content: str) -> CoverageData:
    root = _safe_xml(content)
    sources = [s.text.strip().rstrip("/") for s in root.iter("source") if s.text and s.text.strip()]
    data = CoverageData()
    for cls in root.iter("class"):
        filename = cls.get("filename", "")
        if sources and not any(filename.startswith(s) for s in sources) and sources[0] not in {".", ""}:
            # keep relative names; sources are often absolute runner paths
            pass
        for line in cls.iter("line"):
            try:
                data.add(filename, int(line.get("number", "0")), int(line.get("hits", "0")))
            except ValueError:
                continue
    return data


def parse_lcov(content: str) -> CoverageData:
    data = CoverageData()
    current = None
    for raw in content.splitlines():
        line = raw.strip()
        if line.startswith("SF:"):
            current = line[3:]
        elif line.startswith("DA:") and current:
            parts = line[3:].split(",")
            try:
                data.add(current, int(parts[0]), int(parts[1]))
            except (ValueError, IndexError):
                continue
        elif line == "end_of_record":
            current = None
    return data


_GO_LINE = re.compile(r"^(.+):(\d+)\.\d+,(\d+)\.\d+ \d+ (\d+)$")


def parse_go(content: str, module_prefix: str = "") -> CoverageData:
    data = CoverageData()
    for raw in content.splitlines():
        m = _GO_LINE.match(raw.strip())
        if not m:
            continue
        path, start, end, count = m.group(1), int(m.group(2)), int(m.group(3)), int(m.group(4))
        if module_prefix and path.startswith(module_prefix):
            path = path[len(module_prefix) :]
        for ln in range(start, end + 1):
            data.add(path, ln, count)
    return data


def parse_coverage(fmt: str, content: str) -> CoverageData:
    if fmt == "cobertura":
        return parse_cobertura(content)
    if fmt == "lcov":
        return parse_lcov(content)
    if fmt == "go":
        return parse_go(content)
    raise ValueError(f"unknown coverage format {fmt}")


@dataclass
class TestSummary:
    tests: int = 0
    failures: int = 0
    errors: int = 0
    skipped: int = 0
    failed_cases: list[dict[str, str]] = field(default_factory=list)

    @property
    def failed(self) -> int:
        return self.failures + self.errors


def parse_junit(content: str) -> TestSummary:
    root = _safe_xml(content)
    summary = TestSummary()
    for case in root.iter("testcase"):
        summary.tests += 1
        failure = case.find("failure")
        error = case.find("error")
        if case.find("skipped") is not None:
            summary.skipped += 1
        elif failure is not None or error is not None:
            node = failure if failure is not None else error
            assert node is not None
            if failure is not None:
                summary.failures += 1
            else:
                summary.errors += 1
            summary.failed_cases.append(
                {
                    "name": case.get("name", ""),
                    "classname": case.get("classname", ""),
                    "file": case.get("file", ""),
                    "message": (node.get("message") or (node.text or ""))[:500],
                }
            )
    return summary
