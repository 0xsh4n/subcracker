"""Dataclasses shared across the pipeline: config and result records."""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


class Phase(enum.IntEnum):
    """Pipeline phases.  Values are cumulative: EXPLOIT implies DETECT+RECON."""

    RECON = 1
    DETECT = 2
    EXPLOIT = 3

    @classmethod
    def from_mode(cls, mode: str) -> "Phase":
        return {
            "recon": cls.RECON,
            "detect": cls.DETECT,
            "exploit": cls.EXPLOIT,
            "full": cls.EXPLOIT,
        }.get((mode or "recon").lower(), cls.RECON)


class Severity(enum.IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    def __str__(self) -> str:  # pragma: no cover - trivial
        return self.name


@dataclass
class Finding:
    """A single security-relevant observation about a host."""

    host: str
    type: str
    title: str
    severity: Severity = Severity.INFO
    evidence: str = ""
    detail: str = ""
    phase: str = "detect"
    confirmed: bool = False
    repro: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "host": self.host,
            "type": self.type,
            "title": self.title,
            "severity": str(self.severity),
            "evidence": self.evidence,
            "detail": self.detail,
            "phase": self.phase,
            "confirmed": self.confirmed,
            "repro": self.repro,
        }


@dataclass
class Host:
    """Everything we learn about a single resolved host."""

    host: str
    source: str = "bruteforce"  # where it was first discovered
    ips: List[str] = field(default_factory=list)
    cname: Optional[str] = None
    status_code: Optional[int] = None
    http_url: Optional[str] = None
    final_url: Optional[str] = None
    server: Optional[str] = None
    title: Optional[str] = None
    content_length: Optional[int] = None
    headers: Dict[str, str] = field(default_factory=dict)
    technologies: List[str] = field(default_factory=list)
    open_ports: List[int] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)

    @property
    def ip(self) -> Optional[str]:
        return self.ips[0] if self.ips else None

    @property
    def alive_http(self) -> bool:
        return self.status_code is not None

    def max_severity(self) -> Severity:
        if not self.findings:
            return Severity.INFO
        return max(f.severity for f in self.findings)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "subdomain": self.host,
            "source": self.source,
            "ip": self.ip,
            "ips": self.ips,
            "cname": self.cname,
            "status_code": self.status_code,
            "http_url": self.http_url,
            "final_url": self.final_url,
            "server": self.server,
            "title": self.title,
            "content_length": self.content_length,
            "technologies": self.technologies,
            "open_ports": self.open_ports,
            "takeover_vulnerable": any(
                f.type == "subdomain-takeover" for f in self.findings
            ),
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass
class ScanConfig:
    """All tunables for one run, decoupled from argparse."""

    target: str = ""
    output_dir: str = "output"
    mode: str = "recon"
    threads: int = 50
    timeout: float = 3.0
    dns_servers: List[str] = field(
        default_factory=lambda: ["8.8.8.8", "8.8.4.4", "1.1.1.1", "9.9.9.9"]
    )
    user_agent: str = "SubCracker/3.0 (+https://github.com/0xsh4n/subcracker)"
    verify_ssl: bool = True
    verbose: int = 0

    # Wordlists / recon
    wordlist_files: List[str] = field(default_factory=list)
    passive: bool = False
    crawl: bool = False
    crawl_depth: int = 2
    crawl_timeout: float = 5.0
    max_crawl_urls: int = 500

    # Smart wordlist engine
    smart: bool = False
    mutation_rounds: int = 2
    max_generated: int = 100000
    seed_words: List[str] = field(default_factory=list)

    # Scanning
    ports: str = "80,443,8080,8443"

    # Exploit / validation
    active: bool = False
    rate_limit: float = 0.0  # seconds between active probes per worker

    # Reporting
    report: bool = False

    @property
    def phase(self) -> Phase:
        return Phase.from_mode(self.mode)

    def clamp(self) -> "ScanConfig":
        """Keep numeric tunables within sane bounds."""
        self.threads = max(1, min(self.threads, 200))
        self.timeout = max(1.0, float(self.timeout))
        self.crawl_depth = max(1, min(self.crawl_depth, 5))
        self.crawl_timeout = max(1.0, float(self.crawl_timeout))
        self.max_crawl_urls = max(10, min(self.max_crawl_urls, 2000))
        self.mutation_rounds = max(0, min(self.mutation_rounds, 5))
        self.max_generated = max(1, self.max_generated)
        return self
