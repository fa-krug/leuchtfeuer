"""Bounded YAML loading for files that come from repositories (CI files, ``.leuchtfeuer.yml``).

PyYAML's safe loader builds no objects, but a small file can still be expensive: deep nesting, millions of
events, or aliases that point at aliases ("billion laughs"), which load as shared references and explode as
soon as the document is walked, copied or dumped. Every repository file goes through :func:`load` /
:func:`load_all`, which refuse such files with :class:`UnsafeYaml` (a ``yaml.YAMLError``, so callers that
already treat invalid YAML as missing keep doing so):

* at most ``MAX_BYTES`` of text, ``MAX_EVENTS`` parser events and ``MAX_DEPTH`` levels of nesting (checked on
  the event stream, before anything is composed),
* aliases are allowed (GitLab CI files use anchors), but the document with every alias expanded may have at
  most ``MAX_NODES`` nodes; ``aliases=False`` refuses any alias.
"""

from __future__ import annotations

from typing import Any, Final

import yaml

MAX_BYTES: Final = 2 * 1024 * 1024
MAX_EVENTS: Final = 500_000
MAX_NODES: Final = 1_000_000
#: Nesting of mappings and sequences: composing a deeper document recurses (C stack) and can crash the process.
MAX_DEPTH: Final = 100
#: The C loader when PyYAML was built with libyaml (faster, same results).
BASE_LOADER: Final[Any] = getattr(yaml, "CSafeLoader", yaml.SafeLoader)


class UnsafeYaml(yaml.YAMLError):
    """A YAML text over the limits of this module."""


def _check_events(text: str, loader: Any, aliases: bool) -> None:
    if len(text.encode("utf-8", "surrogatepass")) > MAX_BYTES:
        raise UnsafeYaml(f"the file is larger than {MAX_BYTES // (1024 * 1024)} MB")
    depth = 0
    for count, event in enumerate(yaml.parse(text, Loader=loader)):
        if count >= MAX_EVENTS:
            raise UnsafeYaml(f"the file has more than {MAX_EVENTS} YAML events")
        if isinstance(event, yaml.CollectionStartEvent):
            depth += 1
            if depth > MAX_DEPTH:
                raise UnsafeYaml(f"the file is nested deeper than {MAX_DEPTH} levels")
        elif isinstance(event, yaml.CollectionEndEvent):
            depth -= 1
        elif not aliases and isinstance(event, yaml.AliasEvent):
            raise UnsafeYaml("the file uses YAML aliases")


def _check_size(doc: Any) -> None:
    """Walk the document as if every alias were expanded; stop at MAX_NODES."""
    budget = MAX_NODES
    stack = [doc]
    while stack:
        node = stack.pop()
        budget -= 1
        if budget < 0:
            raise UnsafeYaml(f"the file expands to more than {MAX_NODES} nodes")
        if isinstance(node, dict):
            stack.extend(node.keys())
            stack.extend(node.values())
        elif isinstance(node, list | tuple):
            stack.extend(node)


def load_all(text: str, *, loader: Any = BASE_LOADER, aliases: bool = True) -> list[Any]:
    """The documents of `text`; ``yaml.YAMLError`` (``UnsafeYaml`` included) when it is not YAML or too big."""
    try:
        _check_events(text, loader, aliases)
        docs = list(yaml.load_all(text, Loader=loader))
        _check_size(docs)
    except RecursionError as exc:
        raise UnsafeYaml("the file is nested too deeply") from exc
    except ValueError as exc:  # e.g. an out-of-range timestamp
        raise yaml.YAMLError(str(exc)) from exc
    return docs


def load(text: str, *, loader: Any = BASE_LOADER, aliases: bool = True) -> Any:
    """The single document of `text` (``None`` for an empty one); errors as :func:`load_all`, and for a stream
    of several documents (like ``yaml.safe_load``)."""
    docs = load_all(text, loader=loader, aliases=aliases)
    if len(docs) > 1:
        raise yaml.YAMLError("expected a single document in the stream")
    return docs[0] if docs else None
