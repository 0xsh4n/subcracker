"""EXPLOIT phase: confirm findings and (optionally) actively probe.

Everything here is **non-destructive**.  It issues GET requests only, never
sends payloads that modify state, never attempts authentication, and never
claims a takeover-able resource.  "Confirmation" means re-fetching and
matching a signature so the report distinguishes a guess from a verified
exposure, and attaching reproduction steps an analyst can paste into a bug
report.

Active probing (``--active``) adds path discovery for well-known sensitive
files and a benign reflected-parameter check.  It is rate-limitable and gated
behind an explicit flag because it is noisier.
"""

from __future__ import annotations

import time
import uuid
from typing import List

from .console import logger
from .fingerprints import DIR_LISTING_MARKERS, SENSITIVE_PATHS
from .models import Finding, Host, Severity

_SEV = {
    "INFO": Severity.INFO,
    "LOW": Severity.LOW,
    "MEDIUM": Severity.MEDIUM,
    "HIGH": Severity.HIGH,
    "CRITICAL": Severity.CRITICAL,
}


class ExploitPhase:
    def __init__(self, config, prober) -> None:
        self.config = config
        self.prober = prober

    def run(self, host: Host) -> None:
        self._confirm_takeover(host)
        if self.config.active and host.alive_http:
            self._probe_paths(host)
            self._reflection_probe(host)

    # --------------------------------------------------------- confirmation
    def _confirm_takeover(self, host: Host) -> None:
        from .fingerprints import TAKEOVER_SIGNATURES

        for finding in host.findings:
            if finding.type not in ("subdomain-takeover", "takeover-candidate"):
                continue
            res = self.prober.http_probe(host.host)
            body = (res.body or "").lower()
            for sig in TAKEOVER_SIGNATURES:
                if any(f.lower() in body for f in sig["fingerprints"]):
                    finding.confirmed = True
                    if sig["vulnerable"]:
                        finding.severity = Severity.HIGH
                    finding.type = "subdomain-takeover"
                    finding.title = f"Confirmed subdomain takeover ({sig['service']})"
                    finding.repro = (
                        f"1. dig CNAME {host.host}  -> {host.cname}\n"
                        f"2. curl -s https://{host.host}  -> shows "
                        f"'{sig['fingerprints'][0]}'\n"
                        f"3. The {sig['service']} resource is unclaimed and can be "
                        f"registered by an attacker. (Do not claim it; report it.)"
                    )
                    break

    # ----------------------------------------------------------- active probe
    def _probe_paths(self, host: Host) -> None:
        base = (host.http_url or f"https://{host.host}").rstrip("/")
        for entry in SENSITIVE_PATHS:
            self._sleep()
            url = base + entry["path"]
            res = self.prober.fetch(url, allow_redirects=False)
            if res.status_code is None:
                continue
            if entry.get("needs_200") and not (200 <= res.status_code < 300):
                continue
            body = res.body or ""
            matched = [s for s in entry["signatures"] if s in body]
            if not matched:
                continue
            snippet = self._snippet(body, matched[0])
            host.findings.append(
                Finding(
                    host=host.host,
                    type="exposed-path",
                    title=entry["title"],
                    severity=_SEV.get(entry["severity"], Severity.MEDIUM),
                    evidence=f"{entry['path']} -> {res.status_code}; marker '{matched[0]}'",
                    detail=f"Response excerpt: {snippet}",
                    phase="exploit",
                    confirmed=True,
                    repro=f"curl -s {url}",
                )
            )
            logger.debug("active hit %s %s", host.host, entry["path"])

    def _reflection_probe(self, host: Host) -> None:
        base = (host.http_url or f"https://{host.host}").rstrip("/")
        marker = "scrk" + uuid.uuid4().hex[:8]
        self._sleep()
        res = self.prober.fetch(f"{base}/?scrktest={marker}")
        if res.status_code and marker in (res.body or ""):
            ctype = res.headers.get("content-type", "")
            sev = Severity.LOW if "html" in ctype else Severity.INFO
            host.findings.append(
                Finding(
                    host=host.host,
                    type="reflected-parameter",
                    title="Reflected query parameter",
                    severity=sev,
                    evidence=f"marker '{marker}' reflected in response",
                    detail=(
                        "A query parameter value is echoed back in the response; "
                        "review the reflection context for XSS/injection sinks."
                    ),
                    phase="exploit",
                    confirmed=True,
                    repro=f"curl -s '{base}/?scrktest={marker}'",
                )
            )

    # --------------------------------------------------------------- helpers
    def _snippet(self, body: str, marker: str, radius: int = 60) -> str:
        idx = body.find(marker)
        if idx < 0:
            return body[:120].replace("\n", " ")
        start = max(0, idx - radius)
        end = min(len(body), idx + len(marker) + radius)
        return body[start:end].replace("\n", " ").strip()

    def _sleep(self) -> None:
        if self.config.rate_limit > 0:
            time.sleep(self.config.rate_limit)


def summarize_findings(hosts: List[Host]) -> List[Finding]:
    """Flatten and rank all findings, most severe first."""
    findings: List[Finding] = []
    for host in hosts:
        findings.extend(host.findings)
    findings.sort(key=lambda f: (-int(f.severity), not f.confirmed, f.host))
    return findings
