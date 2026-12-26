"""Test jobs that hand coverage and test reports to the Leuchtfeuer job.

The generator looks at the test jobs of a repository's CI and applies one rule per job or language:

* **used**: a test job already keeps a coverage report (Cobertura, LCOV, Go) as an artifact the
  `leuchtfeuer` job can download: the upload job needs it and `.leuchtfeuer.yml` lists the report.
* **copied**: a test job runs a test runner Leuchtfeuer knows, but its report does not reach the upload job
  (no coverage report, not kept as an artifact, or on GitHub in another workflow). It is copied into a
  Leuchtfeuer test job (`leuchtfeuer:test:<job>` / `lf-test-<job>`) that adds the coverage options and keeps
  the reports, and the original is disabled (GitLab: hidden as `.<job>`, GitHub: `if: ${{ false }}`), so the
  tests still run once and still fail the pipeline as before.
* **created**: a project directory has tests but no job runs them: a new Leuchtfeuer test job runs them in a
  public image from the catalog (`tests.runners`, pulled through the image mirror when one is set).
* **kept**: a job that looks like a test job but cannot be adjusted safely stays as it is; the reason tells
  the team what to add themselves.

Copies and new jobs write their reports to `.leuchtfeuer/tests/<job>/<format>/`, so one glob per format in
`.leuchtfeuer.yml` covers all of them (and the CLI reads them in CI without it). Besides coverage they write a
JUnit report for the test gates: pytest `--junitxml`, Vitest its `junit` reporter, Jest `jest-junit` (only when the
project depends on it), `go test` through gotestsum (a pinned, checksum-verified download from the catalog; without
it go test runs as written), `swift test` `--xunit-output`. `xcodebuild` and `ng test` get none; the outcome says
why. Leuchtfeuer test jobs an older generator wrote get the JUnit options when they are regenerated
(:func:`add_junit`), the team's own test jobs stay as they are.

Everything here works on the file listing and a few manifests read during detection; nothing is executed.
Repository paths in generated shell lines are quoted (`_sh_path`), and changed CI files are written with
`pipelines.write`, so a team's layout and comments stay.
"""

from __future__ import annotations

import copy
import fnmatch
import json
import posixpath
import re
import shlex
from dataclasses import dataclass, field
from typing import Any

from app.core import yamlsafe
from app.core.catalog import load_catalog
from app.services import pipelines
from app.services.pipelines import DEFAULT_OPTIONS, PipelineOptions

GITLAB_PREFIX = pipelines.GITLAB_TEST_PREFIX
GITHUB_PREFIX = pipelines.GITHUB_TEST_PREFIX
LEUCHTFEUER_WORKFLOW = ".github/workflows/leuchtfeuer.yml"
# Directories never searched for tests or manifests (hidden directories are skipped as well).
SKIP_DIRS = {"node_modules", "venv", "__pycache__", "vendor", "Pods", "Carthage", "dist", "build", "site-packages"}
E2E_DIRS = {"e2e", "cypress", "playwright", "e2e-tests"}
PY_MANIFESTS = ("pyproject.toml", "setup.cfg", "setup.py", "Pipfile")
JS_LOCKFILES = {"package-lock.json": "npm", "npm-shrinkwrap.json": "npm", "yarn.lock": "yarn", "pnpm-lock.yaml": "pnpm"}
OTHER_FILES = {"uv.lock", "poetry.lock", "go.mod", "angular.json"}
MAX_READ = 40  # manifests and workflow files read per repository
MAX_TEXT = 256 * 1024
# Report format -> (directory under .leuchtfeuer/tests/<job>/, file extension)
FORMATS = {"cobertura": ("cobertura", "xml"), "lcov": ("lcov", "info"), "go": ("go", "out"), "junit": ("junit", "xml")}
LANGUAGE_NAMES = {"python": "Python", "go": "Go", "javascript": "JavaScript/TypeScript", "swift": "Swift"}

GITLAB_RESERVED = {
    "stages", "variables", "default", "include", "workflow", "image", "services", "before_script",
    "after_script", "cache", "spec",
}  # fmt: skip
TESTISH = re.compile(r"(?i)(?:^|[^a-z])(?:tests?|unit|unittests?|specs?|pytest|jest|vitest|coverage)(?:[^a-z]|$)")
E2E = re.compile(r"(?i)e2e|end-to-end|playwright|cypress|smoke|load-?test|perf")
LANG_HINTS = [
    ("python", re.compile(r"(?<![\w-])(?:python3?|pip3?|uv|poetry|pipenv|tox|nox|hatch|pytest)(?![\w-])")),
    ("go", re.compile(r"(?<![\w-])(?:go|gotestsum|golang)(?![\w-])")),
    ("javascript", re.compile(r"(?<![\w-])(?:npm|npx|yarn|pnpm|node|ng|jest|vitest|karma)(?![\w-])")),
    ("swift", re.compile(r"(?<![\w-])(?:swift|xcodebuild|xcrun|fastlane|xcpretty|xcbeautify)(?![\w-])")),
]


def join_texts(sep: str, parts: list[str]) -> str:
    """Texts joined with ``sep``, empty ones and repeats left out."""
    return sep.join(dict.fromkeys(p for p in parts if p))


def settings() -> dict[str, Any]:
    return dict(load_catalog().get("tests") or {})


def tests_dir() -> str:
    return str(settings().get("reports_dir") or ".leuchtfeuer/tests")


def report_globs() -> dict[str, str]:
    """`.leuchtfeuer.yml` globs per format that cover every Leuchtfeuer test job."""
    base = tests_dir()
    return {fmt: f"{base}/*/{d}/*.{ext}" for fmt, (d, ext) in FORMATS.items()}


def runner_image(language: str) -> str | None:
    for r in settings().get("runners") or []:
        if r.get("language") == language:
            return str(r["image"])
    return None


is_test_job = pipelines.is_test_job

# The shell function that stands in for `go test` in generated lines (see gotestsum_setup).
GO_TEST_WRAPPER = "lf_go_test"
# uname -s/-m of the platforms the catalog's gotestsum assets are for
_GOTESTSUM_PLATFORMS = {
    "linux-amd64": "Linux/x86_64|Linux/amd64",
    "linux-arm64": "Linux/aarch64|Linux/arm64",
    "darwin-amd64": "Darwin/x86_64",
    "darwin-arm64": "Darwin/arm64",
}
_PLAIN = re.compile(r"[A-Za-z0-9_.+-]+")


def gotestsum_setup(download_mirror: str = "") -> str | None:
    """Shell (one `{ …; }` group that never fails) that downloads the catalog's gotestsum release for the job's
    platform, checks its sha256 and defines `lf_go_test <junit file> <format> <go test arguments>`: gotestsum with
    that JUnit file, which runs `go test -json` with the same arguments and exits with its code, or, when the
    download, the check or the platform fails, `go test` as written. None when the catalog has no gotestsum."""
    g = settings().get("gotestsum")
    if not isinstance(g, dict) or not _PLAIN.fullmatch(str(g.get("version") or "")):
        return None
    assets = g.get("assets") if isinstance(g.get("assets"), dict) else {}
    arms = [
        f"{_GOTESTSUM_PLATFORMS[key]}) lf_gn={a['name']} lf_gs={a['sha256']};;"
        for key, a in assets.items()
        if key in _GOTESTSUM_PLATFORMS
        and isinstance(a, dict)
        and _PLAIN.fullmatch(str(a.get("name") or ""))
        and re.fullmatch(r"[0-9a-f]{64}", str(a.get("sha256") or ""))
    ]
    url = pipelines.mirror_download(str(g.get("url") or "").rstrip("/") + "/", download_mirror)
    if not arms or not re.fullmatch(r"https://[A-Za-z0-9._~:/@%+-]+", url):
        return None
    version = g["version"]
    check = (
        'echo "$lf_gs  $lf_gf" | sha256sum -c - >/dev/null 2>&1'
        ' || echo "$lf_gs  $lf_gf" | shasum -a 256 -c - >/dev/null 2>&1'
    )
    return (
        f'{{ lf_gts=; lf_gn=; lf_gs=; case "$(uname -s)/$(uname -m)" in {" ".join(arms)} *) ;; esac;'
        f' lf_gd="${{TMPDIR:-/tmp}}/lf-gotestsum-{version}"; lf_gf="$lf_gd/$lf_gn";'
        ' if [ -n "$lf_gn" ] && mkdir -p "$lf_gd" 2>/dev/null; then'
        f" lf_gok() {{ {check}; }};"
        f' lf_gok || curl -fsSL -o "$lf_gf" "{url}$lf_gn" 2>/dev/null'
        f' || wget -q -O "$lf_gf" "{url}$lf_gn" 2>/dev/null || true;'
        ' lf_gok && tar -xzf "$lf_gf" -C "$lf_gd" gotestsum 2>/dev/null && lf_gts="$lf_gd/gotestsum"; fi;'
        f' [ -n "$lf_gts" ] || echo "Leuchtfeuer: gotestsum {version} is not available, go test runs without a JUnit'
        ' report" >&2;'
        f' {GO_TEST_WRAPPER}() {{ lf_gj=$1; lf_gfmt=$2; shift 2; if [ -n "$lf_gts" ]; then'
        ' "$lf_gts" --junitfile "$lf_gj" --format "$lf_gfmt" -- "$@"; else go test "$@"; fi; }; }'
    )


# --- what detection reads ----------------------------------------------------------------------------------
_SAFE_DIR = re.compile(r"[A-Za-z0-9_.@+/-]+")


def _skipped(path: str) -> bool:
    parts = path.split("/")[:-1]
    return any(p in SKIP_DIRS or p.startswith(".") for p in parts)


def _dir(path: str) -> str:
    return posixpath.dirname(path) or "."


def _is_py_manifest(name: str) -> bool:
    return name in PY_MANIFESTS or fnmatch.fnmatchcase(name, "requirements*.txt")


def _owner(path: str, roots: set[str]) -> str:
    """Nearest directory of ``path`` (or the root) that holds a manifest of its language."""
    d = _dir(path)
    while True:
        if d in roots:
            return d
        if d == ".":
            return "."
        d = _dir(d)


def scan(files: list[str], kind: str) -> dict[str, Any]:
    """Test projects in a repository listing and the files detection should read for them."""
    py_roots, go_roots, js_roots = set(), set(), set()
    known: list[str] = []
    for f in files:
        if _skipped(f):
            continue
        name = f.rsplit("/", 1)[-1]
        if _is_py_manifest(name):
            py_roots.add(_dir(f))
        elif name == "go.mod":
            go_roots.add(_dir(f))
        elif name == "package.json":
            js_roots.add(_dir(f))
        if name in JS_LOCKFILES or name in OTHER_FILES or name == "package.json" or _is_py_manifest(name):
            known.append(f)
    projects: set[tuple[str, str]] = set()
    for f in files:
        if _skipped(f):
            continue
        name = f.rsplit("/", 1)[-1]
        if re.fullmatch(r"test_.+\.py|.+_test\.py", name):
            projects.add(("python", _owner(f, py_roots)))
        elif name.endswith("_test.go"):
            projects.add(("go", _owner(f, go_roots)))
        elif js_roots and re.search(r"\.(?:spec|test)\.[cm]?[jt]sx?$", name) and not set(f.split("/")[:-1]) & E2E_DIRS:
            projects.add(("javascript", _owner(f, js_roots)))
    wanted_dirs = {d for _, d in projects}
    read = sorted(
        (
            f
            for f in known
            if f.rsplit("/", 1)[-1] in {"package.json", "angular.json"}
            or (_is_py_manifest(f.rsplit("/", 1)[-1]) and f.rsplit("/", 1)[-1] != "setup.py" and _dir(f) in wanted_dirs)
        ),
        key=lambda p: (p.count("/"), p),
    )[:MAX_READ]
    workflows = []
    if kind == "github":
        workflows = sorted(
            f
            for f in files
            if f.startswith(".github/workflows/")
            and f.count("/") == 2
            and f.endswith((".yml", ".yaml"))
            and f != LEUCHTFEUER_WORKFLOW
        )[:MAX_READ]
    # Directories end up in generated shell lines (`cd "<dir>"`): only plain path characters.
    projects = {(lang, d) for lang, d in projects if _SAFE_DIR.fullmatch(d)}
    return {
        "projects": [{"language": lang, "dir": d} for lang, d in sorted(projects)],
        "files": sorted(known)[:500],
        "read": read,
        "workflows": workflows,
    }


# --- shell command analysis ------------------------------------------------------------------------------
_SEP = re.compile(r"&&|\|\||[;|()\n]")
_CD = re.compile(r"^\s*(?:cd|pushd)\s+(\S+)\s*$")
_ROOT_VARS = re.compile(
    r"^(?:\"?)(?:\$CI_PROJECT_DIR|\$\{CI_PROJECT_DIR\}|\$GITHUB_WORKSPACE|\$\{GITHUB_WORKSPACE\}|\$\{\{\s*github\.workspace\s*\}\})/?"
)
_PYTEST = re.compile(r"(?:(?<=\s)|^)(?<!--with )(?<!-w )(?:python3?\s+-m\s+)?(?:pytest|py\.test)(?=\s|$)")
_GOTEST = re.compile(r"(?:(?<=\s)|^)go\s+test(?=\s|$)")
_JSRUN = re.compile(
    r"(?:(?<=\s)|^)(?:(?:npx|pnpm\s+exec|yarn(?:\s+exec)?)\s+)?(jest|vitest(?:\s+run)?|ng\s+test|react-scripts\s+test)(?=\s|$)"
)
_SWIFTTEST = re.compile(r"(?:(?<=\s)|^)swift\s+test(?=\s|$)")
_XCODEBUILD = re.compile(r"(?:(?<=\s)|^)(?:xcrun\s+)?xcodebuild(?=\s|$)")
_XCODE_TEST = re.compile(r"(?<!\S)(?:test|test-without-building)(?=\s|$)")
# swift options that decide where the build (and its coverage data) lives; passed on to `--show-bin-path`.
_SWIFT_BUILD_OPTS = re.compile(r"(?<!\S)(?:--package-path|-c|--configuration|--build-path|--scratch-path)(?:=|\s+)\S+")
XCODE_DERIVED_DATA = "$HOME/Library/Developer/Xcode/DerivedData"
# A -derivedDataPath that starts with a variable (`$DD/x`, `${DD}`): kept expandable in double quotes; anything
# else after the `$` (command substitutions, quotes) is a directory Leuchtfeuer cannot tell.
_SHELL_VAR_PATH = re.compile(r"\$(?:\w+|\{\w+\})(?:/[A-Za-z0-9_.@+/-]*)?")
_PKGRUN = re.compile(r"(?:(?<=\s)|^)(npm|yarn|pnpm)\s+(?:(run(?:-script)?)\s+)?([\w:.-]+)(?=\s|$)")
_YARN_BUILTINS = {"install", "add", "remove", "exec", "dlx", "why", "info", "config", "set", "workspaces", "workspace"}


@dataclass
class Analysis:
    """What a job's shell commands do with tests, and the script with Leuchtfeuer's report options."""

    lines: list[str] = field(default_factory=list)
    runners: list[tuple[str, str | None]] = field(default_factory=list)  # (language, working directory)
    outputs: list[tuple[str, str]] = field(default_factory=list)  # reports the commands already write
    # (format, source) copied after the tests; `lcov-find` searches a directory for lcov.info files and
    # `lcov-shell` is a ready shell line that exports LCOV itself (Swift: llvm-cov from the profile data)
    collect: list[tuple[str, str]] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    names: list[str] = field(default_factory=list)  # runner names, for people
    notes: list[str] = field(default_factory=list)  # why a runner writes no JUnit report, for people


# An edit of a script line: insert the text at the position, or replace that many characters with it.
Edit = tuple[int, str] | tuple[int, str, int]


# Commands that install packages name test runners without running them.
_INSTALL = re.compile(
    r"(?<![\w-])(?:pip3?|uv\s+pip|uv\s+add|uv\s+tool|pipx|poetry\s+add|npm|yarn|pnpm|apt-get|apk|brew|go)"
    r"\s+(?:install|i|add|ci|get)(?=\s|$)"
)


def _join(cwd: str, path: str) -> str:
    path = path.strip("\"'")
    root = _ROOT_VARS.match(path)
    if root:
        return posixpath.normpath(path[root.end() :] or ".")
    if path.startswith("/"):
        return path
    return posixpath.normpath(posixpath.join(cwd, path))


def _cd(cwd: str | None, target: str) -> str | None:
    if cwd is None or ("$" in target and not _ROOT_VARS.match(target.strip("\"'"))):
        return None
    return _join(cwd, target)


def _lead(start: int, chunk: str) -> int:
    """Where the command in a chunk starts (after the blanks that follow the separator)."""
    return start + len(chunk) - len(chunk.lstrip())


class _Analyzer:
    """Adds Leuchtfeuer's report options to script lines. ``junit_only`` adds only the JUnit options a Leuchtfeuer
    test job lacks (a job an older generator wrote: its coverage options are already there); ``n`` is the number
    of runners seen before, so the reports of several steps of one job get distinct names."""

    def __init__(self, ctx: Context, root: str, *, junit_only: bool = False, n: int = 0) -> None:
        self.ctx = ctx
        self.root = root
        self.dir = f"{root}/{tests_dir()}/$LF_TEST_ID"
        self.junit_only = junit_only
        self._after = ""  # the lines after the one being analysed (in the same script entry)
        self.n = n
        self.result = Analysis()

    def run(self, lines: list[str], cwd: str | None, prefix: list[str] | None = None) -> Analysis:
        """Analyse script lines; each sees the working directory the commands before it left behind."""
        for line in prefix or []:
            _, cwd = self._line(line, cwd, record=False)
        for line in lines:
            new, cwd = self._line(line, cwd, record=True)
            self.result.lines.append(new)
        return self.result

    def _line(self, line: str, cwd: str | None, *, record: bool) -> tuple[str, str | None]:
        edits: list[tuple[int, str, int]] = []  # (position, text, characters replaced)
        offset = 0
        for raw in line.split("\n"):  # multi-line script entries: line by line, one shell
            self._after = line[offset + len(raw) + 1 :]
            for start, chunk in _split_keep(raw):
                m = _CD.match(chunk)
                if m:
                    cwd = _cd(cwd, m.group(1))
                elif record and not _INSTALL.search(chunk):
                    edits += [(offset + e[0], e[1], _drop(e)) for e in self._chunk(raw, start, chunk, cwd)]
            offset += len(raw) + 1
        # From the end, a replacement before an insertion at the same place (which then lands in front of it).
        for at, text, drop in sorted(edits, key=lambda e: (-e[0], -e[2])):
            line = line[:at] + text + line[at + drop :]
        return line, cwd

    def _chunk(self, text: str, start: int, chunk: str, cwd: str | None) -> list[Edit]:
        m = _PYTEST.search(chunk)
        if m:
            return self._pytest(text, start, chunk, m, cwd)
        m = _GOTEST.search(chunk)
        if m:
            return self._gotest(text, start, chunk, m, cwd)
        m = _SWIFTTEST.search(chunk)
        if m:
            return self._swift(start, chunk, m, cwd)
        m = _XCODEBUILD.search(chunk)
        if m:
            return self._xcode(start, chunk, m, cwd)
        m = _JSRUN.search(chunk)
        if m:
            runner = re.sub(r"\s+", " ", m.group(1))
            return self._js(start, chunk, m.end(), cwd, runner, chunk)
        m = _PKGRUN.search(chunk)
        if m:
            return self._pkg_script(text, start, chunk, m, cwd)
        return []

    # pytest -------------------------------------------------------------------------------------------
    def _pytest(self, text: str, start: int, chunk: str, m: re.Match[str], cwd: str | None) -> list[Edit]:
        self.n += 1
        n = self.n
        self.result.runners.append(("python", cwd))
        self.result.names.append("pytest")
        rest = chunk[m.end() :]
        junit = re.search(r"--junit-?xml[=\s]+(\S+)", rest)
        if self.junit_only:
            if junit:
                return []
            return [
                (start + m.end(), f' --junitxml="{self.dir}/junit/junit-{n}.xml"'),
                (_lead(start, chunk), f'mkdir -p "{self.dir}/junit" && '),
            ]
        flags: list[str] = []
        if not re.search(r"--cov(?=[=\s]|$)", rest):
            flags.append("--cov")
        xml = re.search(r"--cov-report[=\s]+xml(?::(\S+))?(?=\s|$)", rest)
        if xml:
            path = _join(cwd or ".", xml.group(1) or "coverage.xml")
            self.result.outputs.append(("cobertura", path))
            self.result.collect.append(("cobertura", path))
        else:
            flags.append(f'--cov-report=xml:"{self.dir}/cobertura/coverage-{n}.xml"')
        if junit:
            path = _join(cwd or ".", junit.group(1))
            self.result.outputs.append(("junit", path))
            self.result.collect.append(("junit", path))
        else:
            flags.append(f'--junitxml="{self.dir}/junit/junit-{n}.xml"')
        edits = [(start + m.end(), " " + " ".join(flags))]
        before = chunk[: m.start()]
        prefix = f'mkdir -p "{self.dir}/cobertura" "{self.dir}/junit" && '
        if not self.ctx.has_pytest_cov and "pytest-cov" not in before:
            uv = re.search(r"(?<![\w-])uv\s+run(?=\s)", before)
            if uv:
                edits.append((start + uv.end(), " --with pytest-cov"))
            elif re.search(r"(?<![\w-])poetry\s+run\s", before):
                prefix += "poetry run pip install --quiet pytest-cov && "
            elif re.search(r"(?<![\w-])pipenv\s+run\s", before):
                prefix += "pipenv run pip install --quiet pytest-cov && "
            elif re.search(r"(?<![\w-])(?:hatch|tox|nox|pdm|rye)(?![\w-])", before):
                self.result.problems.append(
                    "pytest runs through an environment manager Leuchtfeuer cannot add pytest-cov to; add pytest-cov "
                    "to the project's test dependencies"
                )
            else:
                prefix += "python -m pip install --quiet pytest-cov && "
        edits.append((_lead(start, chunk), prefix))
        return edits

    # go test ------------------------------------------------------------------------------------------
    def _gotest(self, text: str, start: int, chunk: str, m: re.Match[str], cwd: str | None) -> list[Edit]:
        self.n += 1
        n = self.n
        self.result.runners.append(("go", cwd))
        self.result.names.append("go test")
        rest = chunk[m.end() :]
        if GO_TEST_WRAPPER in text:  # a line Leuchtfeuer wrote: the go test in its fallback
            return []
        edits: list[Edit] = []
        dirs: list[str] = []
        if not self.junit_only:
            prof = re.search(r"-coverprofile[=\s]+(\S+)", rest)
            if prof:
                path = _join(cwd or ".", prof.group(1))
                self.result.outputs.append(("go", path))
                self.result.collect.append(("go", path))
            else:
                edits.append((start + m.end(), f' -coverprofile="{self.dir}/go/coverage-{n}.out"'))
                dirs.append(f'"{self.dir}/go"')
        setup = None
        if re.search(r"(?<!\S)-json(?:=true)?(?=\s|$)", rest):
            self._note("`go test -json` keeps its output as it is, so it writes no JUnit report")
        elif not re.search(r"(?<![\w-])(?:gotestsum|go-junit-report)(?![\w-])", text):  # else: the team's own
            setup = gotestsum_setup(self.ctx.options.download_mirror)
        if setup:
            verbose = re.search(r"(?<!\S)-v(?:=true)?(?=\s|$)", rest)
            fmt = "standard-verbose" if verbose else "standard-quiet"
            # `go test` becomes the wrapper (gotestsum when it could be downloaded, else go test as written)
            edits.append((start + m.start(), f'{GO_TEST_WRAPPER} "{self.dir}/junit/go-{n}.xml" {fmt}', len(m.group(0))))
            dirs.append(f'"{self.dir}/junit"')
        if not edits:
            return []
        prefix = f"mkdir -p {' '.join(dirs)} && " + (f"{setup} && " if setup else "")
        edits.append((_lead(start, chunk), prefix))
        return edits

    def _note(self, note: str) -> None:
        if not self.junit_only and note not in self.result.notes:
            self.result.notes.append(note)

    # Swift ------------------------------------------------------------------------------------------------
    def _args(self, rest: str) -> str:
        """The command's arguments, following backslash line continuations into the next lines of the entry."""
        args, after = rest, self._after.split("\n")
        while args.rstrip().endswith("\\") and after:
            nxt = after.pop(0)
            args = args.rstrip()[:-1] + " " + _SEP.split(nxt, maxsplit=1)[0]
        return args

    def _swift(self, start: int, chunk: str, m: re.Match[str], cwd: str | None) -> list[Edit]:
        """`swift test`: SwiftPM writes the profile data; llvm-cov exports it as LCOV after the tests."""
        self.n += 1
        n = self.n
        args = self._args(chunk[m.end() :])
        package = re.search(r"--package-path(?:=|\s+)(\S+)", args)
        where = _join(cwd, package.group(1)) if package and cwd is not None else cwd
        self.result.runners.append(("swift", where))
        self.result.names.append("swift test")
        xunit = re.search(r"--xunit-output(?:=|\s+)(\S+)", args)
        junit_edits: list[Edit] = []
        report = ""
        if not xunit:
            # XCTest writes its results there only with --parallel; Swift Testing always (in a -swift-testing file)
            report = f' --xunit-output "{self.dir}/junit/swift-{n}.xml"'
            junit_edits = [(start + m.end(), report), (_lead(start, chunk), f'mkdir -p "{self.dir}/junit" && ')]
            if not re.search(r"(?<!\S)--parallel(?=\s|$)", args):
                self._note("`swift test` writes XCTest results to --xunit-output only with --parallel")
        if self.junit_only:
            return junit_edits
        if cwd is None:
            self.result.problems.append("`swift test` runs in a directory Leuchtfeuer cannot tell")
            return []
        if re.search(r"--disable-code-coverage(?=\s|$)", args):
            self.result.problems.append("`swift test` runs with --disable-code-coverage")
            return []
        if xunit:
            path = _join(cwd, xunit.group(1))
            self.result.outputs.append(("junit", path))
            self.result.collect.append(("junit", path))
        opts = "".join(" " + o.group(0) for o in _SWIFT_BUILD_OPTS.finditer(args))
        shell_dir = _sh_path(self.root, cwd)
        out = f"{self.dir}/lcov/swift-{n}"
        # Linux: <Package>PackageTests.xctest is the test binary; macOS: a bundle with it in Contents/MacOS.
        script = (
            f'(cd {shell_dir} && bin=$(swift build --show-bin-path{opts}) && prof="$bin/codecov/default.profdata"'
            ' && [ -f "$prof" ] && if command -v xcrun >/dev/null 2>&1; then cov="xcrun llvm-cov"; else cov=llvm-cov;'
            ' fi && for t in "$bin"/*PackageTests.xctest; do t_name=$(basename "$t" .xctest); exe="$t";'
            ' if [ -d "$t" ]; then exe="$t/Contents/MacOS/$t_name"; fi; if [ -f "$exe" ]; then'
            f' mkdir -p "{self.dir}/lcov" && $cov export -format=lcov -instr-profile "$prof" "$exe"'
            f' -ignore-filename-regex="(\\.build|Tests)/" > "{out}-$t_name.raw"'
            f' && sed "s#^SF:{self.root}/#SF:#" "{out}-$t_name.raw" > "{out}-$t_name.info";'
            f' rm -f "{out}-$t_name.raw"; fi; done) || true'
        )
        self.result.collect.append(("lcov-shell", script))
        if re.search(r"--enable-code-coverage(?=\s|$)", args):
            return junit_edits
        return [(start + m.end(), " --enable-code-coverage" + report), *junit_edits[1:]]

    def _xcode(self, start: int, chunk: str, m: re.Match[str], cwd: str | None) -> list[Edit]:
        """`xcodebuild test`: coverage on, then llvm-cov exports the build's profile data as LCOV."""
        args = self._args(chunk[m.end() :])
        if not _XCODE_TEST.search(args):
            return []  # build, archive, …
        self.n += 1
        n = self.n
        self.result.runners.append(("swift", cwd))
        self.result.names.append("xcodebuild test")
        if self.junit_only:
            return []
        self._note(
            "`xcodebuild test` writes its results to an .xcresult bundle, not JUnit: convert it in the job and list "
            "the file under reports.junit in .leuchtfeuer.yml"
        )
        cov = re.search(r"-enableCodeCoverage(?:=|\s+)(\S+)", args)
        if cov and cov.group(1).strip("\"'").upper() == "NO":
            self.result.problems.append("xcodebuild runs with -enableCodeCoverage NO")
            return []
        derived = re.search(r"-derivedDataPath(?:=|\s+)(\S+)", args)
        dd = f'"{XCODE_DERIVED_DATA}"'
        if derived:
            path = derived.group(1).strip("\"'")
            if path.startswith("~/"):
                dd = _sh_path("$HOME", path[2:])
            elif path.startswith("$") and _SHELL_VAR_PATH.fullmatch(path):
                dd = f'"{path}"'  # the team's own variable, expanded as in their script
            elif path.startswith("/"):
                dd = _sh_path(None, path)
            elif cwd is None or path.startswith("$"):
                self.result.problems.append("xcodebuild writes its derived data to a directory Leuchtfeuer cannot tell")
                return []
            else:
                dd = _sh_path(self.root, _join(cwd, path))
        marker = f"{self.dir}/lcov/.xcode-{n}"
        # The newest profile data written by this run; the binaries of its build products are the objects.
        inner = (
            'prof=$1; out=$2; root=$3; shift 3; k=$#; while [ "$k" -gt 0 ]; do b=$1; shift; k=$((k-1));'
            ' b_name=$(basename "$b"); b_name=${b_name%.*}; for f in "$b/Contents/MacOS/$b_name" "$b/$b_name"; do'
            ' if [ -f "$f" ]; then set -- "$@" -object "$f"; break; fi; done; done; [ "$#" -gt 1 ] || exit 0;'
            ' shift; xcrun llvm-cov export -format=lcov -instr-profile "$prof" "$@"'
            ' -ignore-filename-regex="(DerivedData|SourcePackages|Tests?)/" > "$out.raw"'
            ' && sed "s#^SF:$root/#SF:#" "$out.raw" >> "$out"; rm -f "$out.raw"'
        )
        script = (
            f'(prof=$(find {dd} -name Coverage.profdata -newer "{marker}" 2>/dev/null | head -n 1);'
            ' [ -n "$prof" ] && find "${prof%/ProfileData/*}/Products" \\( -name "*.app" -o -name "*.xctest"'
            f' -o -name "*.framework" \\) -prune -exec sh -c \'{inner}\' sh "$prof"'
            f' "{self.dir}/lcov/xcode-{n}.info" "{self.root}" {{}} +) || true'
        )
        self.result.collect.append(("lcov-shell", script))
        edits = [(_lead(start, chunk), f'mkdir -p "{self.dir}/lcov" && touch "{marker}" && ')]
        if not cov:
            edits.append((start + m.end(), " -enableCodeCoverage YES"))
        return edits

    # JavaScript ---------------------------------------------------------------------------------------
    def _pkg_script(self, text: str, start: int, chunk: str, m: re.Match[str], cwd: str | None) -> list[Edit]:
        tool, run, script = m.group(1), m.group(2), m.group(3)
        if tool == "npm" and not run and script not in {"test", "t"}:
            return []
        if tool != "npm" and not run and script in _YARN_BUILTINS:
            return []
        script = "test" if script == "t" else script
        testy = "test" in script
        pkg = self.ctx.package(cwd)
        end = m.end()
        sep = ""
        if tool == "npm":
            dashes = re.match(r"\s+--(?=\s|$)", chunk[end:])
            if dashes:
                end += dashes.end()
            else:
                sep = " --"
        invoked = f"{tool} {script}"
        if pkg is None and self.junit_only:
            # A Leuchtfeuer test job without its package.json at hand: its coverage options name the runner.
            known = _runner_by_coverage_option(chunk)
            return self._js(start, chunk, end, cwd, known, chunk, sep=sep, invoked=invoked) if known else []
        if pkg is None:
            if testy:
                self.result.runners.append(("javascript", cwd))
                self.result.names.append(f"{tool} {script}")
                self.result.problems.append(
                    f"`{tool} {script}` runs in {cwd}, whose package.json was not read"
                    if cwd is not None
                    else (
                        f"`{tool} {script}` runs in a directory Leuchtfeuer cannot tell, whose package.json was not "
                        "read"
                    )
                )
            return []
        command = (pkg.get("scripts") or {}).get(script)
        if not isinstance(command, str):
            return []
        runner, problem = _js_runner(command)
        if runner is None:
            if testy:
                self.result.runners.append(("javascript", cwd))
                self.result.names.append(f"{tool} {script}")
                runs = f"`{tool} {script}` runs `{command}`"
                self.result.problems.append(problem or runs)
            return []
        return self._js(start, chunk, end, cwd, runner, chunk + " " + command, sep=sep, invoked=invoked)

    def _js(
        self,
        start: int,
        chunk: str,
        end: int,
        cwd: str | None,
        runner: str,
        seen: str,
        *,
        sep: str = "",
        invoked: str = "",
    ) -> list[Edit]:
        self.result.runners.append(("javascript", cwd))
        self.result.names.append(invoked or runner)
        self.n += 1
        junit, env = self._js_junit(runner, cwd, seen)
        mkdir = f'mkdir -p "{self.dir}/junit" && ' if junit else ""
        if self.junit_only:
            extra = _js_missing(runner, seen)
            if not junit and not extra:
                return []
            upgraded: list[Edit] = [(start + end, sep + " " + " ".join([*extra, *junit]))]
            return [*upgraded, (_lead(start, chunk), mkdir + env)] if mkdir or env else upgraded
        flags, problem = self._js_flags(runner, cwd, seen)
        if problem:
            self.result.problems.append(problem)
            return []
        edits: list[Edit] = [(start + end, sep + " " + " ".join([*flags, *junit]))]
        prefix = mkdir
        pkg = self.ctx.package(cwd) or {}
        if runner.startswith(("vitest", "ng")) and not _has_dep(
            pkg, "@vitest/coverage-v8", "@vitest/coverage-istanbul"
        ):
            version = _dep(pkg, "vitest")
            if not version or self.ctx.manager(cwd) != "npm":
                self.result.problems.append(
                    "coverage with Vitest needs @vitest/coverage-v8; add it to the devDependencies "
                    f"of {posixpath.join(cwd or '.', 'package.json')}"
                )
                return []
            prefix += f"npm install --no-save --no-audit --no-fund @vitest/coverage-v8@{version} && "
        if prefix or env:  # the environment right before the command
            edits.append((_lead(start, chunk), prefix + env))
        self.result.collect.append(("lcov-find", cwd or "."))
        return edits

    def _js_junit(self, runner: str, cwd: str | None, seen: str) -> tuple[list[str], str]:
        """The options (and the environment prefix) that make a JavaScript test runner write a JUnit report as
        well; nothing when the runner can't, or the command already sets up a JUnit report of its own."""
        if re.search(r"(?i)junit", seen):
            return [], ""
        if runner.startswith("vitest"):
            if "--outputFile" in seen:
                self._note("Vitest writes its reports to the command's own --outputFile, so no JUnit report is added")
                return [], ""
            default = [] if re.search(r"--reporter[=\s]", seen) else ["--reporter=default"]
            return [*default, "--reporter=junit", f'--outputFile.junit="{self.dir}/junit/vitest-{self.n}.xml"'], ""
        if runner in {"jest", "react-scripts test"}:
            pkg = self.ctx.package(cwd)
            if pkg is None:
                return [], ""  # (only a Leuchtfeuer test job without its package.json at hand)
            if not _has_dep(pkg, "jest-junit"):
                self._note(
                    "Jest writes a JUnit report only with jest-junit; add it to the devDependencies of "
                    f"{posixpath.join(cwd or '.', 'package.json')}"
                )
                return [], ""
            default = [] if "--reporters" in seen else ["--reporters=default"]
            return [*default, "--reporters=jest-junit"], f'JEST_JUNIT_OUTPUT_FILE="{self.dir}/junit/jest-{self.n}.xml" '
        if runner == "ng test":
            self._note("`ng test` gets no JUnit report from Leuchtfeuer; add a JUnit reporter to its test target")
        return [], ""

    def _js_flags(self, runner: str, cwd: str | None, seen: str) -> tuple[list[str], str | None]:
        def opt(flag: str, name: str) -> list[str]:
            return [] if name in seen else [flag]

        if runner in {"jest", "react-scripts test"}:
            return [*opt("--coverage", "--coverage"), "--coverageReporters=lcov"], None
        if runner.startswith("vitest"):
            return [
                *opt("--coverage.enabled", "--coverage.enabled"),
                "--coverage.reporter=lcov",
                *_js_missing(runner, seen),
            ], None
        if runner == "ng test":
            builder = self.ctx.angular_test_builder(cwd)
            if builder is None:
                return (
                    [],
                    f"`ng test` runs in {cwd}, whose angular.json was not read"
                    if cwd
                    else "`ng test` runs in an unknown directory, whose angular.json was not read",
                )
            if builder == "karma":
                return (
                    [],
                    (
                        "`ng test` runs Karma; add the lcov reporter to the Karma configuration and keep coverage/ as "
                        "an artifact, or switch to the Vitest unit-test builder"
                    ),
                )
            return [
                *opt("--coverage", "--coverage "),
                "--coverage-reporters=lcov",
                *opt("--watch=false", "--watch"),
            ], None
        return [], f"`{runner}` is not a test runner Leuchtfeuer can add coverage to"


def _js_missing(runner: str, seen: str) -> list[str]:
    """Coverage options a JavaScript test command needs that older generators did not add. Vitest writes no
    coverage report when a test fails unless ``coverage.reportOnFailure`` is set: the scan would carry only
    the other jobs' coverage. (Jest, pytest-cov, Go and llvm-cov write their reports after a failure anyway.)"""
    if runner.startswith("vitest") and "reportOnFailure" not in seen:
        return ["--coverage.reportOnFailure"]
    return []


def _drop(edit: Edit) -> int:
    return edit[2] if len(edit) == 3 else 0


def _split_keep(text: str) -> list[tuple[int, str]]:
    out = []
    start = 0
    for m in _SEP.finditer(text):
        out.append((start, text[start : m.start()]))
        start = m.end()
    out.append((start, text[start:]))
    return out


def _js_runner(command: str) -> tuple[str | None, str | None]:
    """The test runner a package.json script calls, if it is one command Leuchtfeuer can extend."""
    if re.search(r"&&|\|\||[;|]", command):
        return None, f"the test script `{command}` runs several commands"
    words = command.split()
    while words and (re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=\S*", words[0]) or words[0] in {"cross-env", "npx"}):
        words.pop(0)
    head = " ".join(words[:2])
    if words and words[0] == "jest":
        return "jest", None
    if words and words[0] == "vitest":
        return "vitest", None
    if head in {"ng test", "react-scripts test"}:
        return head, None
    if words and words[0] in {"karma", "mocha", "ava", "tap", "node"}:
        return None, f"the test script `{command}` uses {words[0]}, which Leuchtfeuer cannot add coverage to"
    return None, None


def _runner_by_coverage_option(chunk: str) -> str | None:
    """The JavaScript test runner of a line Leuchtfeuer extended, told by the coverage option it added."""
    if "--coverage.reporter=" in chunk:
        return "vitest"
    if "--coverageReporters=" in chunk:
        return "jest"
    if "--coverage-reporters=" in chunk:
        return "ng test"
    return None


def _deps(pkg: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key in ("dependencies", "devDependencies"):
        if isinstance(pkg.get(key), dict):
            out.update(pkg[key])
    return out


def _has_dep(pkg: dict[str, Any], *names: str) -> bool:
    return any(n in _deps(pkg) for n in names)


def _dep(pkg: dict[str, Any], name: str) -> str | None:
    v = _deps(pkg).get(name)
    return v if isinstance(v, str) and re.fullmatch(r"[\w.^~<>=*+-]+", v) else None


# --- context ---------------------------------------------------------------------------------------------
@dataclass
class Context:
    kind: str
    projects: list[dict[str, str]]
    files: set[str]
    manifests: dict[str, str]
    workflows: dict[str, str]
    options: PipelineOptions = DEFAULT_OPTIONS  # mirror the images of new test jobs

    @classmethod
    def from_stack(cls, kind: str, stack: dict[str, Any]) -> Context:
        t = stack.get("tests") if isinstance(stack.get("tests"), dict) else {}
        return cls(
            kind=kind,
            projects=list(t.get("projects") or []),
            files=set(t.get("files") or []),
            manifests=dict(t.get("manifests") or {}),
            workflows=dict(t.get("workflows") or {}),
        )

    @property
    def has_pytest_cov(self) -> bool:
        return any(
            ("pytest-cov" in text or "pytest_cov" in text)
            for path, text in self.manifests.items()
            if _is_py_manifest(path.rsplit("/", 1)[-1])
        )

    def _path(self, cwd: str | None, name: str) -> str | None:
        if cwd is None:
            return None
        return name if cwd == "." else f"{cwd}/{name}"

    def package(self, cwd: str | None) -> dict[str, Any] | None:
        path = self._path(cwd, "package.json")
        text = self.manifests.get(path or "")
        if not text:
            return None
        try:
            doc = json.loads(text)
        except ValueError:
            return None
        return doc if isinstance(doc, dict) else None

    def manager(self, cwd: str | None) -> str:
        for name, manager in JS_LOCKFILES.items():
            if self._path(cwd, name) in self.files:
                return manager
        return "npm"

    def angular_test_builder(self, cwd: str | None) -> str | None:
        """`vitest` or `karma` for the test target of an Angular workspace in ``cwd``."""
        text = self.manifests.get(self._path(cwd, "angular.json") or "")
        if not text:
            return None
        try:
            doc = json.loads(text)
        except ValueError:
            return None
        for project in (doc.get("projects") or {}).values():
            target = ((project or {}).get("architect") or (project or {}).get("targets") or {}).get("test")
            if not isinstance(target, dict):
                continue
            builder = str(target.get("builder") or "")
            runner = str((target.get("options") or {}).get("runner") or "")
            if builder.endswith(":karma") or runner == "karma":
                return "karma"
            if builder.endswith(":unit-test"):
                return "vitest"
        return None


# --- the plan --------------------------------------------------------------------------------------------
@dataclass
class Plan:
    ci: str
    files: dict[str, str] = field(default_factory=dict)  # other CI files that change (GitHub workflows)
    coverage: list[dict[str, str]] = field(default_factory=list)
    junit: list[str] = field(default_factory=list)
    outcomes: list[dict[str, str]] = field(default_factory=list)
    jobs: list[str] = field(default_factory=list)  # jobs the upload job needs

    def add_formats(self, formats: set[str]) -> None:
        globs = report_globs()
        for fmt in sorted(formats):
            if fmt == "junit":
                if globs["junit"] not in self.junit:
                    self.junit.append(globs["junit"])
            else:
                entry = {"format": fmt, "path": globs[fmt]}
                if entry not in self.coverage:
                    self.coverage.append(entry)


def _flatten(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, pipelines.Reference):  # GitLab `!reference [job, key]`: not a command
        return []
    if isinstance(value, list):
        return [s for v in value for s in _flatten(v)]
    return []


def _has_reference(job: dict[str, Any]) -> bool:
    """A GitLab job whose script pulls in lines with `!reference`."""
    return any(
        isinstance(item, pipelines.Reference)
        for key in ("script", "before_script", "after_script")
        for item in (job.get(key) if isinstance(job.get(key), list) else [job.get(key)])
    )


def _sh_path(root: str | None, path: str) -> str:
    """A repository path for a generated shell line: in double quotes when it holds only plain characters
    (`_SAFE_DIR`), else the repository's part quoted with `shlex.quote`. A root variable such as
    `$CI_PROJECT_DIR` stays expandable."""
    if path in {".", ""}:
        return f'"{root}"' if root else '"."'
    if _SAFE_DIR.fullmatch(path):
        return f'"{root}/{path}"' if root else f'"{path}"'
    return f'"{root}"/{shlex.quote(path)}' if root else shlex.quote(path)


def _slug(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "tests"


def _formats_in(text: str) -> set[str]:
    base = tests_dir()
    out = {fmt for fmt, (d, _) in FORMATS.items() if f"{base}/$LF_TEST_ID/{d}/" in text or f"/{d}/" in text}
    if "lcov.info" in text or "--coverage" in text:
        out.add("lcov")
    return out


def _collected_formats(collect: list[tuple[str, str]]) -> set[str]:
    """Report formats the collected files end up in (`lcov-find` and `lcov-shell` give LCOV)."""
    return {"lcov" if fmt in {"lcov-find", "lcov-shell"} else fmt for fmt, _ in collect}


def _covers(runners: list[tuple[str, str | None]], language: str, directory: str) -> bool:
    for lang, cwd in runners:
        if lang != language:
            continue
        if cwd is None or cwd == "." or directory == cwd:
            return True
        if directory.startswith(cwd + "/") or cwd.startswith(directory + "/") or directory == ".":
            return True
    return False


def _hint_languages(text: str) -> list[tuple[str, str | None]]:
    return [(lang, None) for lang, rx in LANG_HINTS if rx.search(text)]


def _disabled_gitlab(job: dict[str, Any]) -> bool:
    if job.get("when") == "never":
        return True
    rules = job.get("rules")
    return (
        isinstance(rules, list) and bool(rules) and all(isinstance(r, dict) and r.get("when") == "never" for r in rules)
    )


def _in_artifacts(path: str, artifacts: Any) -> bool:
    paths = artifacts.get("paths") if isinstance(artifacts, dict) else None
    for a in paths or []:
        if not isinstance(a, str):
            continue
        a = _join(".", a)
        if a in {".", ""} or path == a or path.startswith(a.rstrip("/") + "/") or fnmatch.fnmatchcase(path, a):
            return True
        if "**" in path and path.split("**")[0].rstrip("/").startswith(a.rstrip("/")):
            return True
    return False


def plan(
    kind: str, ci_text: str, stack: dict[str, Any], *, rewire: bool = False, options: PipelineOptions | None = None
) -> Plan:
    """The test jobs' plan; ``rewire`` (GitLab) adjusts a team's test job in place instead of copying it;
    ``options`` (default: this installation's settings) mirror the new jobs' images."""
    ctx = Context.from_stack(kind, stack)
    ctx.options = options if options is not None else PipelineOptions.from_settings()
    if kind == "github":
        return _plan_github(ctx, ci_text)
    return _plan_gitlab(ctx, ci_text, rewire)


def _no_junit(notes: list[str]) -> str:
    """The analysis' notes on runners that write no JUnit report, for an outcome's detail."""
    return "no JUnit report: " + "; ".join(dict.fromkeys(notes)) if notes else ""


def _outcome(job: str, action: str, detail: str, target: str = "", file: str = "") -> dict[str, Any]:
    """A job's outcome."""
    return {"job": job, "action": action, "detail": detail, "target": target, "file": file}


# --- GitLab ----------------------------------------------------------------------------------------------
def _plan_gitlab(ctx: Context, ci_text: str, rewire: bool = False) -> Plan:
    doc = pipelines.load(ci_text)
    result = Plan(ci=ci_text)
    if doc is None:
        return result
    covered: list[tuple[str, str | None]] = []
    changed = False
    rename: dict[str, str] = {}  # original -> hidden name
    copies: dict[str, tuple[str, dict[str, Any]]] = {}  # original -> (copy name, copy job)
    formats: set[str] = set()
    for name, job in list(doc.items()):
        if not isinstance(name, str) or not isinstance(job, dict) or name in GITLAB_RESERVED or name.startswith("."):
            continue
        adjusted = isinstance(job.get("variables"), dict) and "LF_TEST_ID" in job["variables"]
        if is_test_job("gitlab", name) or (adjusted and not name.startswith(".")):
            junit = is_test_job("gitlab", name) and add_junit("gitlab", job, ctx)
            changed = junit or changed
            text = json.dumps(job)
            formats |= _formats_in(text)
            covered += _Analyzer(ctx, "$CI_PROJECT_DIR").run(
                _flatten(job.get("script")), "."
            ).runners or _hint_languages(text)
            result.jobs.append(name)
            what = "Leuchtfeuer test job" if is_test_job("gitlab", name) else "adjusted by Leuchtfeuer"
            added = "; JUnit options added to its test commands" if junit else ""
            result.outcomes.append(_outcome(name, "used", f"{what}: its reports are uploaded{added}"))
            changed = record_result("gitlab", job) or changed
            continue
        if pipelines.is_reserved_name("gitlab", name) or _disabled_gitlab(job) or "trigger" in job:
            continue
        if _has_reference(job):
            # A copy would lose the referenced lines' place in the script: leave the job as it is.
            if TESTISH.search(name) and not E2E.search(name):
                detail = (
                    "its script uses !reference, so Leuchtfeuer leaves it as it is; list its coverage report "
                    "under reports in .leuchtfeuer.yml and keep it as an artifact"
                )
                result.outcomes.append(_outcome(name, "kept", detail))
            continue
        a = _Analyzer(ctx, "$CI_PROJECT_DIR").run(_flatten(job.get("script")), ".", _flatten(job.get("before_script")))
        script_text = "\n".join(_flatten(job.get("script")))
        testish = not E2E.search(name) and bool(
            TESTISH.search(name) or (TESTISH.search(str(job.get("stage") or "")) and re.search(r"\btest", script_text))
        )
        if not a.runners:
            if testish:
                covered += _hint_languages(json.dumps(job.get("script")))
                result.outcomes.append(
                    _outcome(
                        name,
                        "kept",
                        (
                            "looks like a test job, but Leuchtfeuer cannot tell which test runner it "
                            "uses; list its coverage "
                            "report under reports in .leuchtfeuer.yml and keep it as an artifact"
                        ),
                    )
                )
            continue
        covered += a.runners
        runners = ", ".join(dict.fromkeys(a.names))
        artifacts = job.get("artifacts")
        cov = [(f, p) for f, p in a.outputs if f != "junit" and _in_artifacts(p, artifacts)]
        report = (artifacts or {}).get("reports", {}) if isinstance(artifacts, dict) else {}
        cr = report.get("coverage_report") if isinstance(report, dict) else None
        if (
            isinstance(cr, dict)
            and cr.get("coverage_format") == "cobertura"
            and isinstance(cr.get("path"), str)
            and _in_artifacts(_join(".", cr["path"]), artifacts)
        ):
            cov.append(("cobertura", _join(".", cr["path"])))
        if cov:
            for fmt, path in dict.fromkeys(cov):
                entry = {"format": fmt, "path": path}
                if path.startswith(tests_dir() + "/"):
                    formats.add(fmt)
                elif entry not in result.coverage:
                    result.coverage.append(entry)
            for fmt, path in a.outputs:
                if fmt != "junit" or not _in_artifacts(path, artifacts):
                    continue
                if path.startswith(tests_dir() + "/"):
                    formats.add("junit")
                elif path not in result.junit:
                    result.junit.append(path)
            result.jobs.append(name)
            result.outcomes.append(
                _outcome(name, "used", f"runs {runners} and keeps its coverage report as an artifact")
            )
            continue
        if a.problems:
            result.outcomes.append(_outcome(name, "kept", join_texts("; ", a.problems)))
            continue
        notes = _no_junit(a.notes)
        new = copy.deepcopy(job)
        new["script"] = a.lines
        variables = new.get("variables") if isinstance(new.get("variables"), dict) else {}
        variables["LF_TEST_ID"] = _slug(name) + ("-$CI_NODE_INDEX" if "parallel" in job else "")
        new["variables"] = variables
        after = _flatten(job.get("after_script")) + _collect_lines("$CI_PROJECT_DIR", a.collect)
        if after:
            new["after_script"] = after
        new["artifacts"] = _artifacts(job.get("artifacts"))
        record_result("gitlab", new)
        formats |= _formats_in("\n".join(a.lines)) | _collected_formats(a.collect)
        if rewire:
            doc[name] = new
            result.jobs.append(name)
            result.outcomes.append(
                _outcome(
                    name,
                    "modified",
                    join_texts(
                        "; ",
                        [
                            f"runs {runners} without a coverage report Leuchtfeuer receives; adjusted in place "
                            "(rewire): coverage options added, reports kept as artifacts",
                            notes,
                        ],
                    ),
                    name,
                )
            )
            changed = True
            continue
        target = _unique(f"{GITLAB_PREFIX}{name}", doc)
        hidden = _unique(f".{name}", doc)
        copies[name] = (target, new)
        rename[name] = hidden
        result.jobs.append(target)
        result.outcomes.append(
            _outcome(
                name,
                "copied",
                join_texts(
                    "; ",
                    [
                        f"runs {runners} without a coverage report Leuchtfeuer receives; {target} runs it with "
                        f"coverage and keeps the reports, the original is disabled as {hidden}",
                        notes,
                    ],
                ),
                target,
            )
        )
    if copies:
        doc = _apply_gitlab_copies(doc, copies, rename)
    for project in ctx.projects:
        lang, directory = project["language"], project["dir"]
        if _covers(covered, lang, directory):
            continue
        made = _new_job(ctx, "gitlab", lang, directory, doc)
        if made is None:
            continue
        name, job, outcome, fmts = made
        if job is not None:
            doc = _insert_before_ours(doc, name, job)
            result.jobs.append(name)
            formats |= fmts
            if "include" in doc:
                note = ".gitlab-ci.yml includes other files: if one of them already runs these tests, remove this job"
                outcome["detail"] = join_texts("; ", [outcome["detail"], note])
        result.outcomes.append(outcome)
    result.add_formats(formats)
    if result.jobs or copies or changed:
        doc = _wire_doc("gitlab", doc, result.jobs)
        result.ci = pipelines.write("gitlab", doc, ci_text)
    return result


def _insert_before_ours(doc: dict[str, Any], name: str, job: dict[str, Any], kind: str = "gitlab") -> dict[str, Any]:
    """Test jobs go before the scanner jobs, where a regenerated file keeps them."""
    out: dict[str, Any] = {}
    for key, value in doc.items():
        if name not in out and pipelines.is_leuchtfeuer_job(kind, key) and not is_test_job(kind, key):
            out[name] = job
        out[key] = value
    out.setdefault(name, job)
    return out


def _unique(name: str, existing: dict[str, Any]) -> str:
    out, n = name, 2
    while out in existing:
        out, n = f"{name}-{n}", n + 1
    return out


def _artifacts(original: Any) -> dict[str, Any]:
    art = copy.deepcopy(original) if isinstance(original, dict) else {}
    paths = [p for p in (art.get("paths") or []) if isinstance(p, str)]
    if f"{tests_dir()}/" not in paths:
        paths.append(f"{tests_dir()}/")
    art["paths"] = paths
    art["when"] = "always"
    art.setdefault("expire_in", "1 week")
    return art


def _apply_gitlab_copies(
    doc: dict[str, Any], copies: dict[str, tuple[str, dict[str, Any]]], rename: dict[str, str]
) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in doc.items():
        if key in copies:
            out[rename[key]] = value
            target, job = copies[key]
            out[target] = job
        else:
            out[key] = value
    for key, job in out.items():
        if not isinstance(job, dict) or key in rename.values():
            continue
        for ref in ("needs", "dependencies"):
            items = job.get(ref)
            if isinstance(items, list):
                job[ref] = [_rename_need(i, copies) for i in items]
        ext = job.get("extends")
        if isinstance(ext, str) and ext in rename:
            job["extends"] = rename[ext]
        elif isinstance(ext, list):
            job["extends"] = [rename.get(e, e) if isinstance(e, str) else e for e in ext]
    return out


def _rename_need(item: Any, copies: dict[str, tuple[str, dict[str, Any]]]) -> Any:
    if isinstance(item, str) and item in copies:
        return copies[item][0]
    if isinstance(item, dict) and item.get("job") in copies and not item.get("project") and not item.get("pipeline"):
        return {**item, "job": copies[item["job"]][0]}
    return item


def _collect_lines(root: str, collect: list[tuple[str, str]]) -> list[str]:
    """Shell lines that copy reports written elsewhere into .leuchtfeuer/tests/<job>/<format>/ (never fail)."""
    base = f"{root}/{tests_dir()}/$LF_TEST_ID"
    lines: list[str] = []
    for i, (fmt, src) in enumerate(dict.fromkeys(collect), start=1):
        if fmt == "lcov-shell":
            lines.append(src)
            continue
        if fmt == "lcov-find":
            where = _sh_path(root, src)
            lines.append(
                f'n=0; for f in $(find {where} -name node_modules -prune -o -path "*/coverage/*" -name lcov.info'
                f' -print 2>/dev/null); do n=$((n+1)); mkdir -p "{base}/lcov" && cp "$f" "{base}/lcov/js-{i}-$n.info";'
                " done"
            )
            continue
        d, ext = FORMATS[fmt]
        path = _sh_path(None if src.startswith("/") else root, src)
        lines.append(f'if [ -f {path} ]; then mkdir -p "{base}/{d}" && cp {path} "{base}/{d}/collected-{i}.{ext}"; fi')
    return lines


# --- new test jobs ---------------------------------------------------------------------------------------
def _new_job(
    ctx: Context, kind: str, lang: str, directory: str, existing: dict[str, Any]
) -> tuple[str, dict[str, Any] | None, dict[str, str], set[str]] | None:
    image = runner_image(lang)
    label = LANGUAGE_NAMES.get(lang, lang)
    where = "the repository root" if directory == "." else directory
    suffix = lang + ("" if directory == "." else "-" + _slug(directory))
    name = _unique((GITLAB_PREFIX if kind == "gitlab" else GITHUB_PREFIX) + suffix, existing)
    if image is None:
        return None
    image = pipelines.mirror_image(image, ctx.options.image_mirror)
    cd = [] if directory == "." else [f"cd {_sh_path(None, directory)}"]
    if lang == "python":
        reqs = sorted(
            p.rsplit("/", 1)[-1]
            for p in ctx.files
            if _dir(p) == directory and fnmatch.fnmatchcase(p.rsplit("/", 1)[-1], "requirements*.txt")
        )
        has_project = (f"{directory}/pyproject.toml" if directory != "." else "pyproject.toml") in ctx.files
        if has_project:
            base = "uv run --with pytest --with pytest-cov pytest"
        else:
            reqs_args = "".join(f" --with-requirements {r}" for r in reqs)
            base = f"uv run --no-project --with pytest --with pytest-cov{reqs_args} pytest"
        lines = [*cd, base]
    elif lang == "go":
        lines = [*cd, "go test ./..."]
    else:
        pkg = ctx.package(directory)
        test = ((pkg or {}).get("scripts") or {}).get("test")
        if not isinstance(test, str):
            return (
                name,
                None,
                _outcome(
                    where,
                    "missing",
                    (
                        f"{label} tests found, but {posixpath.join(directory, 'package.json')} has no test "
                        "script Leuchtfeuer "
                        "could read; no test job was added"
                    ),
                ),
                set(),
            )
        manager = ctx.manager(directory)
        prefix = "" if directory == "." else directory + "/"
        locked = any(f"{prefix}{lf}" in ctx.files for lf in ("package-lock.json", "npm-shrinkwrap.json"))
        install = {
            "npm": "npm ci --no-audit --no-fund" if locked else "npm install --no-audit --no-fund",
            "yarn": "corepack enable && yarn install",
            "pnpm": "corepack enable && pnpm install --frozen-lockfile",
        }[manager]
        lines = [*cd, install, f"{manager} test"]
    a = _Analyzer(ctx, "$CI_PROJECT_DIR" if kind == "gitlab" else "$GITHUB_WORKSPACE").run(lines, ".")
    if a.problems or not a.runners:
        reason = join_texts("; ", a.problems) if a.problems else "no test runner Leuchtfeuer knows"
        english = f"{label} tests found, but no test job was added: {reason}"
        return (
            name,
            None,
            _outcome(where, "missing", english),
            set(),
        )
    script = list(a.lines)
    collect = _collect_lines("$CI_PROJECT_DIR" if kind == "gitlab" else "$GITHUB_WORKSPACE", a.collect)
    if collect:
        # Collect the reports even when tests fail, then fail with the tests' exit code.
        script = [*script[:-1], f"rc=0; {script[-1]} || rc=$?", *collect, 'exit "$rc"']
    formats = _formats_in("\n".join(a.lines)) | ({"lcov"} if collect else set())
    detail = join_texts(
        "; ",
        [
            f"no CI job runs the {label} tests in {where}; {name} runs them with coverage in {image} (allowed "
            "to fail, so a test environment it lacks does not block the pipeline)",
            _no_junit(a.notes),
        ],
    )
    if kind == "gitlab":
        job: dict[str, Any] = {
            "stage": pipelines.STAGE,
            "image": {"name": image, "entrypoint": [""]},
            "needs": [],
            "variables": {"LF_TEST_ID": suffix},
            "script": script,
            "artifacts": {"when": "always", "expire_in": "1 week", "paths": [f"{tests_dir()}/"]},
            "rules": [
                {"if": "$CI_PIPELINE_SOURCE == 'merge_request_event'"},
                {"if": "$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH"},
            ],
            "allow_failure": True,
        }
    else:
        job = {
            "name": f"Leuchtfeuer: {label} tests" + ("" if directory == "." else f" ({directory})"),
            "runs-on": "ubuntu-latest",
            "timeout-minutes": 30,
            "continue-on-error": True,
            "env": {"LF_TEST_ID": suffix},
            "steps": [
                {"uses": pipelines.action("checkout"), "with": {"persist-credentials": False}},
                {
                    "name": f"{label} tests",
                    # Same absolute path inside the container, so the report paths match the upload job.
                    "run": (
                        'docker run --rm -v "$PWD:$PWD" -w "$PWD" --user 0 -e CI -e GITHUB_WORKSPACE -e LF_TEST_ID '
                        f'--entrypoint sh {image} -ec "$LF_SCRIPT"'
                    ),
                    "env": {"LF_SCRIPT": "\n".join(script)},
                },
                _github_upload(suffix, matrix=False),
            ],
        }
    record_result(kind, job)
    return name, job, _outcome(where, "created", detail, name), formats


# --- the job's result for the gate -----------------------------------------------------------
RESULT_STEP = "Record the result for Leuchtfeuer"
_RESULT_FILE = "$LF_TEST_ID/status"


def _result_command(root: str, status: str, allowed: bool) -> str:
    """Shell that writes the job's result next to its reports: `success`, `failed` … (+ ` allowed`)."""
    target = f"{root}/{tests_dir()}/{_RESULT_FILE}"
    return f'mkdir -p "$(dirname "{target}")" && echo "{status}{" allowed" if allowed else ""}" > "{target}"'


def record_result(kind: str, job: dict[str, Any]) -> bool:
    """Let a Leuchtfeuer test job record how it ended, so the gate can tell a failed test job from tests that
    never ran (a job its rules skipped writes nothing). Idempotent; True if the job changed.

    GitLab: a line in `after_script` (runs after failures too, `$CI_JOB_STATUS`); GitHub: an `if: always()`
    step before the reports are kept (`job.status`). Jobs allowed to fail record ` allowed`.
    """
    before = copy.deepcopy(job)
    if kind == "gitlab":
        allowed = job.get("allow_failure") is True
        after = [line for line in _flatten(job.get("after_script")) if _RESULT_FILE not in line]
        job["after_script"] = [*after, _result_command("$CI_PROJECT_DIR", "$CI_JOB_STATUS", allowed)]
    else:
        steps = job.get("steps")
        if not isinstance(steps, list):
            return False
        allowed = job.get("continue-on-error") is True
        steps[:] = [st for st in steps if not (isinstance(st, dict) and st.get("name") == RESULT_STEP)]
        step = {
            "name": RESULT_STEP,
            "if": "always()",
            "shell": "sh",
            "run": _result_command("$GITHUB_WORKSPACE", "${{ job.status }}", allowed),
        }
        at = next(
            (
                i
                for i, st in enumerate(steps)
                if isinstance(st, dict)
                and "upload-artifact" in str(st.get("uses"))
                and str((st.get("with") or {}).get("name", "")).startswith(GITHUB_PREFIX)
            ),
            len(steps),
        )
        steps.insert(at, step)
    return job != before


# --- JUnit reports of older Leuchtfeuer test jobs ----------------------------------------------------------
def add_junit(kind: str, job: dict[str, Any], ctx: Context | None = None) -> bool:
    """Let a Leuchtfeuer test job an older generator wrote (coverage only) write its JUnit reports too, the way a
    copy made today does: the commands stay, only the JUnit options of their test runners are added. Without
    ``ctx`` (no detection: ``leuchtfeuer init`` without test projects, the standard check) the runners are told by
    the coverage options Leuchtfeuer added; Jest then needs its package.json to know of jest-junit and stays as
    it is. Idempotent; True if the job changed. Only for the generator's own test jobs, never a team's."""
    if ctx is None:
        ctx = Context(kind=kind, projects=[], files=set(), manifests={}, workflows={})
        ctx.options = PipelineOptions.from_settings()  # gotestsum through the download mirror
    root = "$CI_PROJECT_DIR" if kind == "gitlab" else "$GITHUB_WORKSPACE"
    if kind == "gitlab":
        script = job.get("script")
        lines = [script] if isinstance(script, str) else script
        if not isinstance(lines, list) or not all(isinstance(line, str) for line in lines):
            return False  # `!reference` or nested lists: not in the shape the generator writes
        new = _Analyzer(ctx, root, junit_only=True).run(list(lines), ".", _flatten(job.get("before_script"))).lines
        if new == lines:
            return False
        job["script"] = new[0] if isinstance(script, str) else new
        return True
    steps = job.get("steps")
    if not isinstance(steps, list):
        return False
    changed = False
    n = 0
    for step in steps:
        if not isinstance(step, dict):
            continue
        analyzer = _Analyzer(ctx, root, junit_only=True, n=n)
        if isinstance(step.get("run"), str):  # a copied job's steps
            new = analyzer.run([step["run"]], _working_dir({}, job, step)).lines[0]
            if new != step["run"]:
                step["run"], changed = new, True
        env = step.get("env")
        if isinstance(env, dict) and isinstance(env.get("LF_SCRIPT"), str):  # a new job's script in the runner image
            analyzer = _Analyzer(ctx, root, junit_only=True, n=analyzer.n)
            new = "\n".join(analyzer.run(env["LF_SCRIPT"].split("\n"), ".").lines)
            if new != env["LF_SCRIPT"]:
                env["LF_SCRIPT"], changed = new, True
        n = analyzer.n
    return changed


def upgrade_test_jobs(kind: str, ci_text: str, ctx: Context | None = None) -> tuple[str, list[str]]:
    """The CI file with its Leuchtfeuer test jobs writing JUnit reports and the coverage options older generators
    lacked (:func:`add_junit`), and the jobs that changed; the rest of the file is written as it was."""
    doc = pipelines.load(ci_text)
    jobs = (doc.get("jobs") if kind == "github" else doc) if isinstance(doc, dict) else None
    if not isinstance(jobs, dict):
        return ci_text, []
    changed = [
        str(name)
        for name, job in jobs.items()
        if is_test_job(kind, name) and isinstance(job, dict) and add_junit(kind, job, ctx)
    ]
    return (pipelines.write(kind, doc, ci_text) if changed else ci_text), changed


# --- GitHub ----------------------------------------------------------------------------------------------
def _github_upload(slug: str, *, matrix: bool) -> dict[str, Any]:
    return {
        "name": "Keep the test reports for Leuchtfeuer",
        "uses": pipelines.action("upload_artifact"),
        "if": "always()",
        "with": {
            "name": f"{GITHUB_PREFIX}{slug}" + ("-${{ strategy.job-index }}" if matrix else ""),
            "path": tests_dir(),
            "include-hidden-files": True,
            "if-no-files-found": "warn",
            "retention-days": 7,
        },
    }


def _github_disabled(job: dict[str, Any]) -> bool:
    cond = job.get("if")
    return cond is False or (
        isinstance(cond, str) and re.fullmatch(r"\s*(?:\$\{\{\s*)?false(?:\s*\}\})?\s*", cond) is not None
    )


def _runs_on_windows(job: dict[str, Any]) -> bool:
    return "windows" in json.dumps(job.get("runs-on") or "").lower()


def _plan_github(ctx: Context, ci_text: str) -> Plan:
    doc = pipelines.load(ci_text)
    result = Plan(ci=ci_text)
    if doc is None or not isinstance(doc.get("jobs"), dict):
        return result
    jobs: dict[str, Any] = doc["jobs"]
    covered: list[tuple[str, str | None]] = []
    formats: set[str] = set()
    for name, job in jobs.items():
        if is_test_job("github", name) and isinstance(job, dict):
            junit = add_junit("github", job, ctx)
            text = json.dumps(job)
            formats |= _formats_in(text)
            covered += _github_runners(ctx, job, {}) or _hint_languages(text)
            result.jobs.append(name)
            added = "; JUnit options added to its test commands" if junit else ""
            result.outcomes.append(_outcome(name, "used", f"Leuchtfeuer test job: its reports are uploaded{added}"))
            record_result("github", job)
    for path, text in sorted(ctx.workflows.items()):
        wf = pipelines.load(text)
        if wf is None or not isinstance(wf.get("jobs"), dict):
            continue
        disable: list[tuple[str, str]] = []
        for name, job in wf["jobs"].items():
            if not isinstance(name, str) or not isinstance(job, dict) or "uses" in job or _github_disabled(job):
                continue
            label = f"{path.rsplit('/', 1)[-1]}: {name}"
            steps = job.get("steps") if isinstance(job.get("steps"), list) else []
            analyses, problems = _github_steps(ctx, wf, job, steps)
            runners = [r for a in analyses.values() for r in a.runners]
            testish = (TESTISH.search(name) or TESTISH.search(str(job.get("name") or ""))) and not E2E.search(name)
            if not runners:
                if testish:
                    covered += _hint_languages(json.dumps(steps))
                    result.outcomes.append(
                        _outcome(
                            label,
                            "kept",
                            "looks like a test job, but Leuchtfeuer cannot tell which test runner it uses",
                            file=path,
                        )
                    )
                continue
            covered += runners
            names = ", ".join(dict.fromkeys(n for a in analyses.values() for n in a.names))
            notes = _no_junit([note for a in analyses.values() for note in a.notes])
            if job.get("needs"):
                problems.append("it needs other jobs of its workflow, so it cannot run on its own in leuchtfeuer.yml")
            if _runs_on_windows(job):
                problems.append("it runs on Windows")
            if problems:
                result.outcomes.append(_outcome(label, "kept", join_texts("; ", problems), file=path))
                continue
            target = _unique(GITHUB_PREFIX + _slug(name), jobs)
            jobs = doc["jobs"] = _insert_before_ours(
                jobs, target, _github_copy(wf, name, job, analyses, target), "github"
            )
            for a in analyses.values():
                formats |= _formats_in("\n".join(a.lines)) | _collected_formats(a.collect)
            result.jobs.append(target)
            dependents = sorted(
                str(k)
                for k, j in wf["jobs"].items()
                if isinstance(j, dict)
                and name in ([j["needs"]] if isinstance(j.get("needs"), str) else j.get("needs") or [])
            )
            if dependents:
                detail = (
                    f"runs {names}; {target} in leuchtfeuer.yml runs it with coverage and keeps the "
                    "reports. The original "
                    f"stays enabled because {', '.join(dependents)} need it, so the tests run twice"
                )
            else:
                detail = (
                    f"runs {names} in another workflow, whose reports the Leuchtfeuer job cannot download; {target} in "
                    "leuchtfeuer.yml runs it with coverage (on pushes to the default branch and pull "
                    "requests), the original "
                    "is disabled with if: ${{ false }}"
                )
                disable.append((name, target))
            result.outcomes.append(_outcome(label, "copied", join_texts("; ", [detail, notes]), target, path))
        if disable:
            result.files[path] = _disable_github_jobs(text, disable)
    for project in ctx.projects:
        lang, directory = project["language"], project["dir"]
        if _covers(covered, lang, directory):
            continue
        made = _new_job(ctx, "github", lang, directory, jobs)
        if made is None:
            continue
        name, job, outcome, fmts = made
        if job is not None:
            jobs = doc["jobs"] = _insert_before_ours(jobs, name, job, "github")
            result.jobs.append(name)
            formats |= fmts
        result.outcomes.append(outcome)
    result.add_formats(formats)
    if result.jobs:
        doc = _wire_doc("github", doc, result.jobs)
        result.ci = pipelines.write("github", doc, ci_text)
    return result


def _working_dir(wf: dict[str, Any], job: dict[str, Any], step: dict[str, Any]) -> str:
    for holder in (step, ((job.get("defaults") or {}).get("run") or {}), ((wf.get("defaults") or {}).get("run") or {})):
        wd = holder.get("working-directory") if isinstance(holder, dict) else None
        if isinstance(wd, str) and wd:
            return _join(".", wd)
    return "."


def _shell(wf: dict[str, Any], job: dict[str, Any], step: dict[str, Any]) -> str:
    for holder in (step, ((job.get("defaults") or {}).get("run") or {}), ((wf.get("defaults") or {}).get("run") or {})):
        sh = holder.get("shell") if isinstance(holder, dict) else None
        if isinstance(sh, str) and sh:
            return sh
    return "bash"


def _github_steps(
    ctx: Context, wf: dict[str, Any], job: dict[str, Any], steps: list[Any]
) -> tuple[dict[int, Analysis], list[str]]:
    analyses: dict[int, Analysis] = {}
    problems: list[str] = []
    n = 0
    for i, step in enumerate(steps):
        if not isinstance(step, dict) or not isinstance(step.get("run"), str):
            continue
        analyzer = _Analyzer(ctx, "$GITHUB_WORKSPACE", n=n)
        a = analyzer.run([step["run"]], _working_dir(wf, job, step))
        n = analyzer.n
        if not a.runners:
            continue
        if _shell(wf, job, step).split()[0] in {"pwsh", "powershell", "cmd", "python"}:
            problems.append(f"step {i + 1} runs in {_shell(wf, job, step)}")
        problems += a.problems
        analyses[i] = a
    return analyses, problems


def _github_runners(ctx: Context, job: dict[str, Any], wf: dict[str, Any]) -> list[tuple[str, str | None]]:
    steps = job.get("steps") if isinstance(job.get("steps"), list) else []
    analyses, _ = _github_steps(ctx, wf, job, steps)
    return [r for a in analyses.values() for r in a.runners]


def _github_copy(
    wf: dict[str, Any], name: str, job: dict[str, Any], analyses: dict[int, Analysis], target: str
) -> dict[str, Any]:
    new = {"name": f"Leuchtfeuer tests: {job.get('name') or name}", **copy.deepcopy(job)}
    new["name"] = f"Leuchtfeuer tests: {job.get('name') or name}"
    new.pop("needs", None)
    new.pop("outputs", None)
    matrix = isinstance(job.get("strategy"), dict) and "matrix" in job["strategy"]
    slug = target[len(GITHUB_PREFIX) :]
    env = {
        **(wf.get("env") if isinstance(wf.get("env"), dict) else {}),
        **(job.get("env") if isinstance(job.get("env"), dict) else {}),
    }
    env["LF_TEST_ID"] = slug + ("-${{ strategy.job-index }}" if matrix else "")
    new["env"] = env
    for key in ("defaults", "permissions"):
        if key not in new and key in wf:
            new[key] = copy.deepcopy(wf[key])
    steps = new["steps"]
    collect: list[tuple[str, str]] = []
    for i, a in analyses.items():
        steps[i]["run"] = a.lines[0]
        collect += a.collect
    lines = _collect_lines("$GITHUB_WORKSPACE", collect)
    if lines:
        steps.append(
            {
                "name": "Collect the test reports for Leuchtfeuer",
                "if": "always()",
                "shell": "sh",
                "run": "\n".join(lines),
            }
        )
    steps.append(_github_upload(slug, matrix=matrix))
    record_result("github", new)
    return new


def _disable_github_jobs(text: str, jobs: list[tuple[str, str]]) -> str:
    """Set `if: ${{ false }}` on jobs of a workflow, keeping its comments and layout where possible."""
    lines = text.split("\n")
    for name, target in jobs:
        lines = _disable_one(lines, name, target) or lines
    out = "\n".join(lines)
    before, after = pipelines.load(text), pipelines.load(out)
    names = {n for n, _ in jobs}
    ok = (
        before is not None
        and after is not None
        and {k: v for k, v in before.items() if k != "jobs"} == {k: v for k, v in after.items() if k != "jobs"}
        and set(before["jobs"]) == set(after["jobs"])
        and all(
            (after["jobs"][k] == v) if k not in names else ({**v, "if": "${{ false }}"} == after["jobs"][k])
            for k, v in before["jobs"].items()
        )
    )
    if ok:
        return out
    doc = copy.deepcopy(before) or {}  # unusual layout: rewrite the file (comments are lost)
    for name, _ in jobs:
        doc["jobs"][name]["if"] = "${{ false }}"
    return pipelines.dump(doc)


def _disable_one(lines: list[str], name: str, target: str) -> list[str] | None:
    jobs_at = next((i for i, line in enumerate(lines) if re.match(r"jobs\s*:\s*(#.*)?$", line)), None)
    if jobs_at is None:
        return None
    child = next(
        (len(x) - len(x.lstrip()) for x in lines[jobs_at + 1 :] if x.strip() and not x.lstrip().startswith("#")), 0
    )
    if child == 0:
        return None
    key = re.compile(rf"^ {{{child}}}[\"']?{re.escape(name)}[\"']?\s*:\s*(#.*)?$")
    start = None
    indent = child
    for i in range(jobs_at + 1, len(lines)):
        line = lines[i]
        if line.strip() and not line.lstrip().startswith("#") and not line.startswith((" ", "\t")):
            break
        if key.match(line):
            start = i
            break
    if start is None:
        return None
    end = len(lines)
    inner = None
    for i in range(start + 1, len(lines)):
        line = lines[i]
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        width = len(line) - len(line.lstrip())
        if width <= indent:
            end = i
            break
        inner = width if inner is None else min(inner, width)
    if inner is None:
        return None
    note = f"  # Leuchtfeuer: runs as {target} in leuchtfeuer.yml"
    for i in range(start + 1, end):
        m = re.match(rf"^ {{{inner}}}if\s*:\s*(.*)$", lines[i])
        if m:
            old = m.group(1).strip()
            if not old or old[0] in "|>":
                return None
            return [*lines[:i], " " * inner + "if: ${{ false }}" + note + f" (was: {old})", *lines[i + 1 :]]
    return [*lines[: start + 1], " " * inner + "if: ${{ false }}" + note, *lines[start + 1 :]]


# --- wiring the upload job ---------------------------------------------------------------------------------
def _wire_doc(kind: str, doc: dict[str, Any], names: list[str]) -> dict[str, Any]:
    jobs = doc.get("jobs") if kind == "github" else doc
    if not isinstance(jobs, dict):
        return doc
    upload = jobs.get(pipelines.UPLOAD_JOB)
    if not isinstance(upload, dict):
        return doc
    needs = upload.get("needs")
    needs = [needs] if isinstance(needs, str) else list(needs or [])
    have = {pipelines._need_name(n) for n in needs}
    for name in names:
        if name in have or name not in jobs:
            continue
        needs.append(name if kind == "github" else {"job": name, "artifacts": True, "optional": True})
    upload["needs"] = needs
    if kind == "github":
        steps = upload.get("steps") if isinstance(upload.get("steps"), list) else []
        pattern = f"{GITHUB_PREFIX}*"
        if not any(isinstance(s, dict) and (s.get("with") or {}).get("pattern") == pattern for s in steps):
            at = next(
                (
                    i + 1
                    for i, s in enumerate(steps)
                    if isinstance(s, dict) and "download-artifact" in str(s.get("uses"))
                ),
                1 if steps else 0,
            )
            steps.insert(
                at,
                {
                    "uses": pipelines.action("download_artifact"),
                    "continue-on-error": True,
                    "with": {"pattern": pattern, "path": tests_dir(), "merge-multiple": True},
                },
            )
            upload["steps"] = steps
    return doc


def wire(kind: str, ci_text: str, names: list[str]) -> str:
    """Make the upload job need the test jobs (and, on GitHub, download their reports); idempotent."""
    doc = pipelines.load(ci_text)
    if doc is None or not names:
        return ci_text
    before = copy.deepcopy(doc)
    doc = _wire_doc(kind, doc, names)
    if doc == before:
        return ci_text
    return pipelines.write(kind, doc, ci_text)


def jobs_named(kind: str, ci_text: str, names: list[str]) -> dict[str, Any]:
    """The jobs of a CI file with these names (missing ones left out)."""
    doc = pipelines.load(ci_text) or {}
    jobs = doc.get("jobs") if kind == "github" else doc
    if not isinstance(jobs, dict):
        return {}
    return {n: jobs[n] for n in names if n in jobs}


def existing(kind: str, ci_text: str) -> Plan:
    """The plan for the Leuchtfeuer test jobs a CI file already has, without test detection (``leuchtfeuer init``
    sends none): they write JUnit reports (:func:`add_junit`), the upload job needs them (on GitHub it downloads
    their reports) and ``.leuchtfeuer.yml`` reads their report formats. Nothing else changes."""
    ci_text, _ = upgrade_test_jobs(kind, ci_text)
    jobs = test_jobs_of(kind, ci_text)
    result = Plan(ci=wire(kind, ci_text, list(jobs)), jobs=list(jobs))
    formats: set[str] = set()
    for job in jobs.values():
        formats |= _formats_in(json.dumps(job))
    result.add_formats(formats)
    return result


def test_jobs_of(kind: str, ci_text: str) -> dict[str, Any]:
    """The Leuchtfeuer test jobs of a CI file, to check that an edit left them alone."""
    doc = pipelines.load(ci_text) or {}
    jobs = doc.get("jobs") if kind == "github" else doc
    if not isinstance(jobs, dict):
        return {}
    return {k: v for k, v in jobs.items() if is_test_job(kind, k)}


# --- .leuchtfeuer.yml ---------------------------------------------------------------------------------------
def merge_reports(config_text: str, coverage: list[dict[str, str]], junit: list[str]) -> str:
    """Add report entries to the `reports:` section of a .leuchtfeuer.yml; other sections stay as written."""
    import yaml

    if not coverage and not junit:
        return config_text
    try:
        doc = yamlsafe.load(config_text)
    except yaml.YAMLError:
        return config_text
    if not isinstance(doc, dict):
        return config_text
    reports = doc.get("reports") if isinstance(doc.get("reports"), dict) else {}
    cov = [c for c in (reports.get("coverage") or []) if isinstance(c, dict)]
    jun = [j for j in (reports.get("junit") or []) if isinstance(j, str)]
    new_cov = cov + [c for c in coverage if c not in cov]
    new_jun = jun + [j for j in junit if j not in jun]
    if new_cov == cov and new_jun == jun:
        return config_text
    block = ["reports:", "  junit:" + ("" if new_jun else " []")]
    block += [f"    - {json.dumps(j)}" for j in new_jun]
    block.append("  coverage:" + ("" if new_cov else " []"))
    block += [f"    - {{format: {c['format']}, path: {json.dumps(c['path'])}}}" for c in new_cov]
    for key, value in reports.items():
        if key not in {"junit", "coverage"}:
            dumped = yaml.safe_dump({key: value}, default_flow_style=False, sort_keys=False).rstrip("\n")
            block += ["  " + line for line in dumped.split("\n")]
    lines = config_text.rstrip("\n").split("\n")
    start = next((i for i, line in enumerate(lines) if re.match(r"reports\s*:", line)), None)
    if start is None:
        lines += block
    else:
        end = start + 1
        while end < len(lines) and (not lines[end].strip() or lines[end][:1] in {" ", "\t"}):
            end += 1
        while end > start + 1 and not lines[end - 1].strip():
            end -= 1
        lines[start:end] = block
    return "\n".join(lines) + "\n"
