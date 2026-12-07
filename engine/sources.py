"""External data sources for discovery and target-specific wordlist building.

Everything here is free and keyless:

*   Certificate transparency / passive DNS  - crt.sh, HackerTarget,
    AlienVault OTX, RapidDNS, Anubis/JLDC.
*   Historical URLs                          - the Wayback Machine CDX API.
*   The target site itself                   - a shallow scrape for vocabulary.

Each function is defensive and returns empty on failure so a dead source never
breaks a run.  Functions take explicit request options rather than a session so
they can be used from any phase.
"""

from __future__ import annotations

import json
import re
from typing import Set, Tuple
from urllib.parse import urlparse

import requests
from bs4 import BeautifulSoup

from .console import logger
from .util import is_valid_label, subdomain_part, tokenize

# Words too generic to be useful as subdomain seeds.
STOPWORDS: Set[str] = {
    "the", "and", "for", "you", "your", "our", "with", "that", "this", "are",
    "was", "were", "from", "have", "has", "had", "not", "but", "all", "can",
    "will", "more", "about", "page", "home", "html", "http", "https", "www",
    "com", "net", "org", "index", "click", "here", "please", "copyright",
    "rights", "reserved", "privacy", "policy", "terms", "cookie", "cookies",
    "function", "return", "const", "var", "let", "null", "true", "false",
    "div", "span", "class", "style", "script", "window", "document", "width",
    "height", "color", "font", "left", "right", "top", "bottom", "button",
    "value", "name", "type", "text", "data", "content", "title", "header",
    "footer", "menu", "nav", "list", "item", "link", "image", "images",
    "email", "phone", "address", "contact",
}

_WORD_RE = re.compile(r"[a-zA-Z][a-zA-Z0-9]{2,19}")


def _get(url: str, ua: str, verify: bool, timeout: float) -> str:
    resp = requests.get(
        url, timeout=timeout, headers={"User-Agent": ua}, verify=verify
    )
    resp.raise_for_status()
    return resp.text


# --------------------------------------------------------------- passive DNS
def crtsh(root: str, ua: str, verify: bool, timeout: float) -> Set[str]:
    out: Set[str] = set()
    text = _get(f"https://crt.sh/?q=%25.{root}&output=json", ua, verify, timeout)
    try:
        rows = json.loads(text)
    except ValueError:
        return out
    for row in rows:
        for field in ("name_value", "common_name"):
            for line in str(row.get(field) or "").splitlines():
                host = line.strip().lstrip("*.").lower()
                if host.endswith("." + root) or host == root:
                    out.add(host)
    return out


def hackertarget(root: str, ua: str, verify: bool, timeout: float) -> Set[str]:
    out: Set[str] = set()
    text = _get(f"https://api.hackertarget.com/hostsearch/?q={root}", ua, verify, timeout)
    if "API count exceeded" in text or "error" in text.lower():
        return out
    for line in text.splitlines():
        host = line.split(",", 1)[0].strip().lower()
        if host.endswith("." + root) or host == root:
            out.add(host)
    return out


def alienvault(root: str, ua: str, verify: bool, timeout: float) -> Set[str]:
    out: Set[str] = set()
    text = _get(
        f"https://otx.alienvault.com/api/v1/indicators/domain/{root}/passive_dns",
        ua, verify, timeout,
    )
    try:
        data = json.loads(text)
    except ValueError:
        return out
    for row in data.get("passive_dns", []):
        host = str(row.get("hostname", "")).strip().lower().rstrip(".")
        if host.endswith("." + root) or host == root:
            out.add(host)
    return out


def rapiddns(root: str, ua: str, verify: bool, timeout: float) -> Set[str]:
    out: Set[str] = set()
    text = _get(f"https://rapiddns.io/subdomain/{root}?full=1", ua, verify, timeout)
    soup = BeautifulSoup(text, "html.parser")
    for cell in soup.find_all("td"):
        val = cell.get_text(strip=True).lower()
        if val.endswith("." + root) or val == root:
            out.add(val)
    return out


def anubis(root: str, ua: str, verify: bool, timeout: float) -> Set[str]:
    out: Set[str] = set()
    text = _get(f"https://jldc.me/anubis/subdomains/{root}", ua, verify, timeout)
    try:
        data = json.loads(text)
    except ValueError:
        return out
    for host in data:
        host = str(host).strip().lower().rstrip(".")
        if host.endswith("." + root) or host == root:
            out.add(host)
    return out


_PASSIVE = (
    ("crt.sh", crtsh),
    ("hackertarget", hackertarget),
    ("alienvault", alienvault),
    ("rapiddns", rapiddns),
    ("anubis", anubis),
)


def passive_hosts(
    root: str, ua: str, verify: bool, timeout: float, verbose: int = 0
) -> Set[str]:
    """Union of all passive-DNS sources, filtered to the target zone."""
    hosts: Set[str] = set()
    # Passive endpoints can be slow; give them a longer floor than DNS timeout.
    net_timeout = max(15.0, timeout * 3)
    for name, fn in _PASSIVE:
        try:
            found = fn(root, ua, verify, net_timeout)
            hosts |= found
            if verbose:
                logger.info("passive %s: %d hosts", name, len(found))
        except Exception as exc:  # noqa: BLE001
            logger.debug("passive source %s failed: %s", name, exc)
    return {h for h in hosts if h.endswith("." + root) or h == root}


# --------------------------------------------------------------- wayback
def wayback(
    root: str, ua: str, verify: bool, timeout: float, limit: int = 8000
) -> Tuple[Set[str], Set[str]]:
    """Return (hosts, path-word tokens) harvested from archived URLs."""
    hosts: Set[str] = set()
    words: Set[str] = set()
    url = (
        "http://web.archive.org/cdx/search/cdx?"
        f"url=*.{root}/*&output=text&fl=original&collapse=urlkey&limit={limit}"
    )
    try:
        text = _get(url, ua, verify, max(20.0, timeout * 4))
    except Exception as exc:  # noqa: BLE001
        logger.debug("wayback failed: %s", exc)
        return hosts, words
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            parsed = urlparse(line if "://" in line else "http://" + line)
        except Exception:  # noqa: BLE001
            continue
        host = (parsed.netloc or "").split(":", 1)[0].lower()
        if host.endswith("." + root) or host == root:
            hosts.add(host)
        for seg in (parsed.path or "").split("/"):
            for tok in _WORD_RE.findall(seg):
                tok = tok.lower()
                if tok not in STOPWORDS:
                    words.add(tok)
    return hosts, words


# --------------------------------------------------------------- site scrape
def scrape_words(
    start_url: str,
    root: str,
    ua: str,
    verify: bool,
    timeout: float,
    max_pages: int = 12,
) -> Tuple[Set[str], Set[str]]:
    """Shallow CeWL-style scrape of the live site for vocabulary + labels."""
    words: Set[str] = set()
    labels: Set[str] = set()
    seen: Set[str] = set()
    queue = [start_url, "https://www." + root, "https://" + root]
    host_re = re.compile(
        r"[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?(?:\.[a-z0-9]"
        r"(?:[a-z0-9\-]{0,61}[a-z0-9])?)+",
        re.IGNORECASE,
    )
    while queue and len(seen) < max_pages:
        url = queue.pop(0)
        if url in seen:
            continue
        seen.add(url)
        try:
            resp = requests.get(
                url, timeout=timeout, headers={"User-Agent": ua},
                verify=verify, allow_redirects=True,
            )
        except Exception as exc:  # noqa: BLE001
            logger.debug("scrape failed %s: %s", url, exc)
            continue
        ctype = resp.headers.get("Content-Type", "")
        if "text/html" not in ctype and "javascript" not in ctype:
            continue
        body = resp.text or ""
        # labels mentioned anywhere in the body
        for match in host_re.findall(body):
            part = subdomain_part(match.lower(), root)
            if part and is_valid_label(part):
                labels.add(part)
        # visible-text vocabulary
        soup = None
        try:
            soup = BeautifulSoup(body, "html.parser")
            visible = soup.get_text(" ")
        except Exception:  # noqa: BLE001
            visible = body
        for tok in _WORD_RE.findall(visible):
            tok = tok.lower()
            if tok not in STOPWORDS:
                words.add(tok)
        # follow a few same-site links one level deep
        if soup is not None and len(seen) + len(queue) < max_pages:
            for a in soup.find_all("a", href=True):
                href = a.get("href", "")
                if href.startswith("/") and not href.startswith("//"):
                    nxt = resp.url.rstrip("/") + href
                    if nxt not in seen and nxt not in queue:
                        queue.append(nxt)
    return words, labels


# --------------------------------------------------------------- helpers
def hosts_to_labels(hosts: Set[str], root: str) -> Set[str]:
    labels: Set[str] = set()
    for host in hosts:
        part = subdomain_part(host, root)
        if part and is_valid_label(part):
            labels.add(part)
    return labels


def label_word_tokens(labels: Set[str]) -> Set[str]:
    words: Set[str] = set()
    for label in labels:
        for tok in tokenize(label):
            if len(tok) >= 2 and not tok.isdigit() and tok not in STOPWORDS:
                words.add(tok)
    return words
