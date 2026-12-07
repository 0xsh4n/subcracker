"""DETECT phase: fingerprint live hosts and surface misconfiguration signals.

Runs once per live host with the body already fetched by the pipeline, so it
performs at most one *extra* request (the CORS reflection probe).  Heavier,
request-hungry checks live in the EXPLOIT phase instead.
"""

from __future__ import annotations

from typing import List, Optional

from .console import logger
from .fingerprints import (
    DIR_LISTING_MARKERS,
    PORT_SERVICES,
    SECURITY_HEADERS,
    TAKEOVER_SIGNATURES,
    TECH_BODY,
    TECH_HEADERS,
)
from .models import Finding, Host, Severity
from .net import HttpResult, Prober

_ADMIN_HINTS = ("admin", "login", "portal", "dashboard", "manage", "console", "panel")


class DetectPhase:
    def __init__(self, prober: Prober) -> None:
        self.prober = prober

    def inspect(self, host: Host, http: HttpResult) -> None:
        """Enrich ``host`` in place with technologies and findings."""
        host.technologies = self._fingerprint(http)
        self._check_takeover(host, http)
        if http.status_code is not None:
            self._check_dir_listing(host, http)
            self._check_security_headers(host, http)
            self._check_cors(host)
            self._check_interesting_status(host, http)
        self._annotate_ports(host)

    # ------------------------------------------------------- fingerprinting
    def _fingerprint(self, http: HttpResult) -> List[str]:
        tech: List[str] = []
        for header, needles in TECH_HEADERS.items():
            value = (http.headers.get(header) or "").lower()
            if not value:
                continue
            for needle in needles:
                if needle in value:
                    label = needle.title() if needle != "aws" else "AWS"
                    if label not in tech:
                        tech.append(label)
        body = (http.body or "").lower()
        for needle, label in TECH_BODY.items():
            if needle in body and label not in tech:
                tech.append(label)
        return tech

    # ------------------------------------------------------------ takeover
    def _check_takeover(self, host: Host, http: HttpResult) -> None:
        cname = host.cname
        if cname is None:
            cname = self.prober.resolve_cname(host.host)
            host.cname = cname
        body = (http.body or "").lower()

        for sig in TAKEOVER_SIGNATURES:
            cname_match = bool(cname) and any(
                c.lower() in cname.lower() for c in sig["cnames"]
            )
            fp_match = any(f.lower() in body for f in sig["fingerprints"])
            if not (cname_match or fp_match):
                continue
            if fp_match and cname_match:
                sev = Severity.HIGH if sig["vulnerable"] else Severity.MEDIUM
                host.findings.append(
                    Finding(
                        host=host.host,
                        type="subdomain-takeover",
                        title=f"Potential subdomain takeover ({sig['service']})",
                        severity=sev,
                        evidence=f"CNAME -> {cname}; matched fingerprint in body",
                        detail=(
                            f"The host is a dangling CNAME to {sig['service']} and the "
                            "response shows the service's unclaimed-resource page."
                        ),
                        phase="detect",
                        confirmed=False,
                    )
                )
                return
            if cname_match:
                # CNAME points at a known service but no fingerprint yet.
                host.findings.append(
                    Finding(
                        host=host.host,
                        type="takeover-candidate",
                        title=f"Dangling-service candidate ({sig['service']})",
                        severity=Severity.LOW,
                        evidence=f"CNAME -> {cname}",
                        detail="CNAME targets a takeover-prone service; verify claim status.",
                        phase="detect",
                    )
                )
                return

        # Classic dangling CNAME: resolves to a name that itself does not resolve.
        if cname and not self.prober.host_resolves(cname):
            host.findings.append(
                Finding(
                    host=host.host,
                    type="dangling-cname",
                    title="Dangling CNAME (target does not resolve)",
                    severity=Severity.MEDIUM,
                    evidence=f"CNAME -> {cname} (NXDOMAIN)",
                    detail="The CNAME target no longer resolves; may be claimable.",
                    phase="detect",
                )
            )

    # --------------------------------------------------------------- signals
    def _check_dir_listing(self, host: Host, http: HttpResult) -> None:
        if http.status_code == 200 and any(m in http.body for m in DIR_LISTING_MARKERS):
            host.findings.append(
                Finding(
                    host=host.host,
                    type="directory-listing",
                    title="Open directory listing",
                    severity=Severity.LOW,
                    evidence="Response body contains a directory index",
                    phase="detect",
                )
            )

    def _check_security_headers(self, host: Host, http: HttpResult) -> None:
        if not (host.http_url or "").startswith("https"):
            return
        missing = [
            reason
            for header, reason in SECURITY_HEADERS.items()
            if header not in http.headers
        ]
        if missing:
            host.findings.append(
                Finding(
                    host=host.host,
                    type="missing-security-headers",
                    title=f"Missing security headers ({len(missing)})",
                    severity=Severity.INFO,
                    evidence="; ".join(missing),
                    phase="detect",
                )
            )

    def _check_cors(self, host: Host) -> None:
        origin = "https://evil.example"
        res = self.prober.fetch(
            host.http_url or f"https://{host.host}",
            read_body=False,
            extra_headers={"Origin": origin},
        )
        acao = res.headers.get("access-control-allow-origin", "")
        acac = res.headers.get("access-control-allow-credentials", "").lower()
        if acao == origin or acao == "*":
            sev = Severity.MEDIUM if (acao == origin and acac == "true") else Severity.LOW
            host.findings.append(
                Finding(
                    host=host.host,
                    type="cors-misconfiguration",
                    title="Permissive CORS policy",
                    severity=sev,
                    evidence=f"ACAO: {acao}; ACAC: {acac or 'absent'}",
                    detail="Reflected/wildcard CORS origin observed.",
                    phase="detect",
                )
            )

    def _check_interesting_status(self, host: Host, http: HttpResult) -> None:
        code = http.status_code
        label = (host.host.split(".", 1)[0]) + " " + (http.title or "")
        if code in (401, 403) and any(h in label.lower() for h in _ADMIN_HINTS):
            host.findings.append(
                Finding(
                    host=host.host,
                    type="protected-admin",
                    title=f"Protected admin surface ({code})",
                    severity=Severity.INFO,
                    evidence=f"{code} on an admin-looking host",
                    phase="detect",
                )
            )
        elif code is not None and code >= 500:
            host.findings.append(
                Finding(
                    host=host.host,
                    type="server-error",
                    title=f"Server error ({code})",
                    severity=Severity.INFO,
                    evidence=f"HTTP {code}",
                    phase="detect",
                )
            )

    def _annotate_ports(self, host: Host) -> None:
        risky = {21, 23, 2375, 3306, 5432, 6379, 9200, 27017, 11211, 3389, 445}
        hits = [p for p in host.open_ports if p in risky]
        if hits:
            services = ", ".join(f"{p}/{PORT_SERVICES.get(p, '?')}" for p in hits)
            host.findings.append(
                Finding(
                    host=host.host,
                    type="exposed-service",
                    title="Sensitive service port reachable",
                    severity=Severity.MEDIUM,
                    evidence=services,
                    detail="A database/management port answered a TCP connect.",
                    phase="detect",
                )
            )
