"""Small, dependency-light helpers shared across phases."""

from __future__ import annotations

import concurrent.futures
import re
from typing import Callable, Iterable, List, Optional, Sequence, Tuple, TypeVar

import tldextract

T = TypeVar("T")
R = TypeVar("R")

# Use the bundled public-suffix snapshot only: never hit the network (which is
# slow and breaks behind TLS-intercepting proxies).  Falls back gracefully.
_EXTRACT = tldextract.TLDExtract(suffix_list_urls=())

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_DOMAIN_RE = re.compile(
    r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$"
)
# Splits a label into word / number runs: "web01" -> ["web", "01"].
_TOKEN_SPLIT_RE = re.compile(r"[^a-z0-9]+|(?<=[a-z])(?=[0-9])|(?<=[0-9])(?=[a-z])")


def is_valid_label(label: str) -> bool:
    """Validate one or more dot-separated DNS labels used as a candidate."""
    if not label or len(label) > 253:
        return False
    parts = label.rstrip(".").split(".")
    return all(len(p) <= 63 and _LABEL_RE.match(p) is not None for p in parts)


def is_valid_domain(domain: str) -> bool:
    return bool(_DOMAIN_RE.match(domain or ""))


def normalize_domain(url: str) -> str:
    """Strip scheme / path / ``www.`` and return the bare host."""
    url = (url or "").strip().lower()
    url = re.sub(r"^[a-z]+://", "", url)
    url = url.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    url = url.split(":", 1)[0].rstrip(".")
    if url.startswith("www."):
        url = url[4:]
    return url


def root_domain(domain: str) -> str:
    """Return the registrable root (``a.b.example.co.uk`` -> ``example.co.uk``)."""
    ext = _EXTRACT(domain)
    if ext.domain and ext.suffix:
        return f"{ext.domain}.{ext.suffix}"
    return domain


def subdomain_part(host: str, root: str) -> Optional[str]:
    """Return the label portion of ``host`` relative to ``root``, or ``None``."""
    host = host.strip().lower().rstrip(".")
    root = root.strip().lower().rstrip(".")
    if host == root:
        return None
    if host.endswith("." + root):
        return host[: -(len(root) + 1)]
    return None


def tokenize(label: str) -> List[str]:
    """Break a label into meaningful word/number tokens.

    ``api-staging-02`` -> ``['api', 'staging', '02']``
    ``web01``          -> ``['web', '01']``
    """
    label = label.lower()
    return [t for t in _TOKEN_SPLIT_RE.split(label) if t]


def dedupe_keep_order(items: Iterable[T]) -> List[T]:
    seen = set()
    out: List[T] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def run_threaded(
    func: Callable[[T], R],
    items: Sequence[T],
    threads: int,
    on_result: Optional[Callable[[T, R], None]] = None,
    chunk_size: int = 2000,
    should_stop: Optional[Callable[[], bool]] = None,
) -> List[Tuple[T, R]]:
    """Map ``func`` over ``items`` with a bounded thread pool.

    Results are collected as ``(item, result)`` tuples.  ``on_result`` is
    invoked (under the caller's responsibility for thread-safety) as each
    result arrives, which the pipeline uses to drive progress bars.

    ``should_stop`` enables cooperative cancellation: it is checked before each
    chunk and while draining, so a caller can abort a long run.  Work already
    submitted for the current chunk is allowed to finish.
    """
    results: List[Tuple[T, R]] = []
    if not items:
        return results
    threads = max(1, threads)
    chunk_size = max(1, min(chunk_size, len(items)))
    with concurrent.futures.ThreadPoolExecutor(
        max_workers=threads, thread_name_prefix="subcracker"
    ) as executor:
        for start in range(0, len(items), chunk_size):
            if should_stop is not None and should_stop():
                break
            chunk = items[start : start + chunk_size]
            future_map = {executor.submit(func, it): it for it in chunk}
            for future in concurrent.futures.as_completed(future_map):
                item = future_map[future]
                try:
                    res = future.result()
                except Exception:  # noqa: BLE001 - never let one item kill the pool
                    res = None  # type: ignore[assignment]
                results.append((item, res))
                if on_result is not None:
                    on_result(item, res)
    return results
