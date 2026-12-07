"""RECON phase: assemble the candidate attack surface.

Sources, in order of cost:
  1. Passive OSINT (free, no API key)  - crt.sh, HackerTarget, AlienVault OTX,
     RapidDNS, Anubis/JLDC.
  2. User-supplied wordlists.
  3. Website crawling (CeWL-style label extraction).
  4. The smart engine's static seed expansion (when smart mode is on).

The phase returns a set of *labels* (relative to the root domain); the
pipeline is responsible for resolving them with the shared thread pool so that
progress reporting stays in one place.
"""

from __future__ import annotations

import os
import time
from pathlib import Path
from typing import List, Optional, Set
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup

from .console import COLORS, console, logger
from .models import ScanConfig
from .net import Prober
from .util import is_valid_label, root_domain, subdomain_part, tokenize
from .wordgen import SmartWordlistEngine

_IGNORED_CRAWL = {
    "www", "http", "https", "html", "index", "home", "page", "null", "true",
    "false", "function", "return", "const", "var", "let",
}


class ReconPhase:
    def __init__(
        self,
        config: ScanConfig,
        prober: Prober,
        wordgen: SmartWordlistEngine,
        root: str,
    ) -> None:
        self.config = config
        self.prober = prober
        self.wordgen = wordgen
        self.root = root
        self.passive_hosts: Set[str] = set()
        self.crawled_urls: Set[str] = set()

    # ------------------------------------------------------------------ main
    def gather_candidates(self) -> Set[str]:
        candidates: Set[str] = set()

        if self.config.passive:
            found = self.passive_enum()
            candidates |= found
            console.print(
                f"[{COLORS['success']}]Passive OSINT contributed "
                f"{len(found)} candidate labels[/]"
            )

        wl = self.load_wordlists()
        candidates |= wl
        if wl:
            console.print(
                f"[{COLORS['success']}]Loaded {len(wl)} labels from wordlist(s)[/]"
            )

        if self.config.crawl:
            crawled = self.crawl()
            candidates |= crawled
            console.print(
                f"[{COLORS['success']}]Crawling contributed {len(crawled)} labels[/]"
            )

        # Smart mode with no wordlist: seed the brute list from the engine.
        if self.config.smart and not wl:
            seeds = self._derive_seeds(candidates)
            generated = set(self.wordgen.generate(seeds, cap=self.config.max_generated))
            candidates |= generated
            console.print(
                f"[{COLORS['success']}]Smart engine seeded "
                f"{len(generated)} initial candidates[/]"
            )

        candidates = {c for c in candidates if is_valid_label(c)}
        return candidates

    # -------------------------------------------------------------- passive
    def passive_enum(self) -> Set[str]:
        console.print(f"[{COLORS['info']}]Querying passive OSINT sources...[/]")
        from . import sources

        hosts = sources.passive_hosts(
            self.root,
            self.config.user_agent,
            self.config.verify_ssl,
            self.config.timeout,
            self.config.verbose,
        )
        self.passive_hosts = hosts
        return sources.hosts_to_labels(hosts, self.root)

    # ------------------------------------------------------------ wordlists
    def load_wordlists(self) -> Set[str]:
        labels: Set[str] = set()
        paths = self._resolve_wordlist_paths()
        for path in paths:
            try:
                size = os.path.getsize(path)
                if size > 50 * 1024 * 1024:
                    console.print(
                        f"[{COLORS['warning']}]Large wordlist {path} "
                        f"({size/1024/1024:.1f} MB)[/]"
                    )
                # utf-8-sig strips a leading BOM so Windows-saved wordlists
                # do not lose their first entry.
                with open(path, "r", encoding="utf-8-sig", errors="ignore") as fh:
                    for line in fh:
                        line = line.strip().lower()
                        if not line or line.startswith("#"):
                            continue
                        part = subdomain_part(line, self.root) if "." in line else line
                        candidate = part if part is not None else line
                        if is_valid_label(candidate):
                            labels.add(candidate)
            except Exception as exc:  # noqa: BLE001
                console.print(f"[{COLORS['error']}]Error reading {path}: {exc}[/]")
                logger.error("wordlist error %s: %s", path, exc)
        return labels

    def _resolve_wordlist_paths(self) -> List[Path]:
        if self.config.wordlist_files:
            resolved = []
            for wl in self.config.wordlist_files:
                p = Path(wl)
                if p.exists():
                    resolved.append(p)
                else:
                    console.print(f"[{COLORS['warning']}]Wordlist not found: {wl}[/]")
            return resolved
        for candidate in (
            Path("subdomains.txt"),
            Path("wordlists/subdomains.txt"),
            Path("/usr/share/wordlists/subdomains.txt"),
            Path("/usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt"),
        ):
            if candidate.exists():
                return [candidate]
        return []

    # --------------------------------------------------------------- crawl
    def crawl(self) -> Set[str]:
        console.print(
            f"[{COLORS['info']}]Crawling {self.root} (depth {self.config.crawl_depth}) "
            f"for subdomain hints...[/]"
        )
        start_url = self.config.target
        if not start_url.startswith(("http://", "https://")):
            start_url = "https://" + start_url
        queue = [(start_url, 0)]
        self.crawled_urls = set()
        labels: Set[str] = set()
        start_time = time.time()

        while queue and len(self.crawled_urls) < self.config.max_crawl_urls:
            if time.time() - start_time > 600:
                console.print(f"[{COLORS['warning']}]Crawl time limit reached[/]")
                break
            url, depth = queue.pop(0)
            if url in self.crawled_urls or depth > self.config.crawl_depth:
                continue
            self.crawled_urls.add(url)
            try:
                resp = requests.get(
                    url,
                    timeout=self.config.crawl_timeout,
                    headers={"User-Agent": self.config.user_agent},
                    verify=self.config.verify_ssl,
                    allow_redirects=True,
                )
            except requests.exceptions.RequestException as exc:
                logger.debug("crawl error %s: %s", url, exc)
                continue
            ctype = resp.headers.get("Content-Type", "")
            if not ("text/html" in ctype or "application/json" in ctype):
                continue
            labels |= self._extract_labels(resp.text)
            if depth < self.config.crawl_depth and "text/html" in ctype:
                queue.extend(self._extract_links(url, resp.text, depth))
        console.print(f"[{COLORS['muted']}]Crawled {len(self.crawled_urls)} URLs[/]")
        return labels

    def _extract_labels(self, text: str) -> Set[str]:
        import re as _re

        labels: Set[str] = set()
        pattern = _re.compile(
            r"([a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?(?:\.[a-z0-9]"
            r"(?:[a-z0-9\-]{0,61}[a-z0-9])?)+)",
            _re.IGNORECASE,
        )
        for match in pattern.findall(text or ""):
            host = match.lower()
            part = subdomain_part(host, self.root)
            if part and is_valid_label(part):
                labels.add(part)
        return labels

    def _extract_links(self, base_url: str, html: str, depth: int):
        out = []
        try:
            soup = BeautifulSoup(html, "html.parser")
        except Exception:  # noqa: BLE001
            return out
        for tag in soup.find_all("a", href=True):
            href = tag.get("href", "").strip()
            if not href or href.startswith(("#", "javascript:", "mailto:", "tel:")):
                continue
            try:
                absolute = urljoin(base_url, href)
                netloc = urlparse(absolute).netloc
                if self.root in netloc and absolute not in self.crawled_urls:
                    out.append((absolute, depth + 1))
            except Exception:  # noqa: BLE001
                continue
        return out

    # --------------------------------------------------------------- seeds
    def _derive_seeds(self, candidates: Set[str]) -> List[str]:
        seeds: Set[str] = set(self.config.seed_words)
        # The registrable name itself is always a strong seed.
        seeds.add(root_domain(self.root).split(".")[0])
        for label in list(candidates)[:200]:
            for tok in tokenize(label):
                if len(tok) >= 3 and not tok.isdigit() and tok not in _IGNORED_CRAWL:
                    seeds.add(tok)
        return [s for s in seeds if is_valid_label(s)] or [self.root.split(".")[0]]
