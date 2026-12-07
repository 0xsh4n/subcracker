"""The orchestrator that escalates RECON -> DETECT -> EXPLOIT."""

from __future__ import annotations

from datetime import datetime
from typing import Dict, List, Optional

from rich.progress import (
    BarColumn,
    Progress,
    TextColumn,
    TimeElapsedColumn,
    TimeRemainingColumn,
)
from rich.table import Table

from .console import COLORS, SEVERITY_COLORS, console, logger, phase_header
from .detect import DetectPhase
from .models import Finding, Host, Phase, ScanConfig, Severity
from .net import Prober
from .recon import ReconPhase
from .report import Reporter
from .util import normalize_domain, root_domain, subdomain_part
from .validate import ExploitPhase, summarize_findings
from .wordgen import SmartWordlistEngine


class Pipeline:
    def __init__(self, config: ScanConfig, cancel=None) -> None:
        self.config = config.clamp()
        # Optional zero-arg callable returning True to abort (web Stop button).
        self.cancel = cancel
        self.target = normalize_domain(config.target)
        self.root = root_domain(self.target)
        self.prober = Prober(
            dns_servers=config.dns_servers,
            timeout=config.timeout,
            user_agent=config.user_agent,
            verify_ssl=config.verify_ssl,
            threads=config.threads,
        )
        self.wordgen = SmartWordlistEngine(root=self.root)
        self.recon = ReconPhase(self.config, self.prober, self.wordgen, self.root)
        self.detect = DetectPhase(self.prober)
        self.exploit = ExploitPhase(self.config, self.prober)
        self.hosts: List[Host] = []
        self.findings: List[Finding] = []
        self.tried = 0

    # ------------------------------------------------------------------ run
    def run(self) -> bool:
        started = datetime.now()
        if not self.target:
            console.print(f"[bold {COLORS['error']}]No valid target supplied.[/]")
            return False
        if not self.prober.host_resolves(self.root):
            console.print(
                f"[bold {COLORS['error']}]Target {self.root} does not resolve.[/]"
            )
            return False

        self._print_target_info()

        # ---- RECON -------------------------------------------------------
        phase_header("recon", "Mapping the attack surface")
        candidates = sorted(self.recon.gather_candidates())
        self.tried = len(candidates)
        if not candidates:
            console.print(f"[{COLORS['warning']}]No candidates to resolve.[/]")
            return False
        console.print(
            f"[bold {COLORS['info']}]Resolving {len(candidates)} candidates "
            f"with {self.config.threads} threads[/]"
        )
        self.hosts = self._resolve_labels(candidates, "Resolving candidates")

        if self.config.smart:
            self._smart_loop()

        console.print(
            f"[bold {COLORS['success']}]Recon complete: "
            f"{len(self.hosts)} live hosts[/]"
        )

        # ---- DETECT / EXPLOIT -------------------------------------------
        if self.config.phase >= Phase.DETECT and self.hosts:
            label = "detect" if self.config.phase == Phase.DETECT else "exploit"
            sub = (
                "Fingerprinting + takeover + misconfig signals"
                if self.config.phase == Phase.DETECT
                else "Fingerprint, detect, then confirm findings"
                + (" (active probing on)" if self.config.active else "")
            )
            phase_header(label, sub)
            self._analyze_hosts()
        else:
            # recon-only still needs HTTP status for the classic table
            self._analyze_hosts(recon_only=True)

        self.findings = summarize_findings(self.hosts)

        # ---- REPORT ------------------------------------------------------
        ended = datetime.now()
        meta = {
            "started": started.strftime("%Y-%m-%d %H:%M:%S"),
            "duration": str(ended - started).split(".")[0],
            "candidates": self.tried,
        }
        self._print_summary(meta)
        Reporter(self.config, self.root).write(self.hosts, self.findings, meta)
        return True

    # --------------------------------------------------------------- stages
    def _resolve_labels(self, labels: List[str], description: str) -> List[Host]:
        hosts: List[Host] = []
        with Progress(
            TextColumn("[bold blue]{task.description}"),
            BarColumn(),
            TextColumn("[green]{task.completed}/{task.total}"),
            TimeRemainingColumn(),
            console=console,
        ) as progress:
            task = progress.add_task(description, total=len(labels))

            def worker(label: str) -> Optional[Host]:
                host = f"{label}.{self.root}"
                ips = self.prober.resolve_a(host)
                if not ips:
                    return None
                cname = self.prober.resolve_cname(host)
                return Host(host=host, ips=ips, cname=cname, source="recon")

            def on_result(_label, result):
                progress.update(task, advance=1)
                if result is not None:
                    hosts.append(result)
                    if self.config.verbose:
                        progress.console.print(
                            f"[{COLORS['success']}][+][/] {result.host} "
                            f"-> {result.ip}"
                        )

            from .util import run_threaded

            run_threaded(
                worker, labels, self.config.threads, on_result,
                should_stop=self.cancel,
            )
        return hosts

    def _smart_loop(self) -> None:
        phase_header("recon · smart mutations", "Learning naming patterns and expanding")
        tried = {subdomain_part(h.host, self.root) for h in self.hosts}
        tried.discard(None)
        live_labels = [subdomain_part(h.host, self.root) for h in self.hosts]
        live_labels = [l for l in live_labels if l]
        self.wordgen.learn(live_labels)

        for rnd in range(1, self.config.mutation_rounds + 1):
            if not live_labels or (self.cancel and self.cancel()):
                break
            muts = self.wordgen.mutate(
                live_labels,
                base_tokens=self.config.seed_words,
                cap=self.config.max_generated,
            )
            fresh = [m for m in muts if m not in tried]
            if not fresh:
                console.print(f"[{COLORS['muted']}]Round {rnd}: no new candidates[/]")
                break
            tried.update(fresh)
            self.tried += len(fresh)
            console.print(
                f"[{COLORS['info']}]Round {rnd}: testing "
                f"{len(fresh)} mutated candidates[/]"
            )
            new_hosts = self._resolve_labels(fresh, f"Mutation round {rnd}")
            if not new_hosts:
                console.print(f"[{COLORS['muted']}]Round {rnd}: no new hits[/]")
                break
            self.hosts.extend(new_hosts)
            new_labels = [subdomain_part(h.host, self.root) for h in new_hosts]
            new_labels = [l for l in new_labels if l]
            live_labels.extend(new_labels)
            self.wordgen.learn(new_labels)
            console.print(
                f"[bold {COLORS['success']}]Round {rnd}: "
                f"+{len(new_hosts)} new hosts[/]"
            )

    def _analyze_hosts(self, recon_only: bool = False) -> None:
        if not self.hosts:
            return
        ports = self._parse_ports()
        phase = self.config.phase

        with Progress(
            TextColumn("[bold blue]{task.description}"),
            BarColumn(),
            TextColumn("[green]{task.completed}/{task.total}"),
            TimeElapsedColumn(),
            console=console,
        ) as progress:
            task = progress.add_task("Analyzing hosts", total=len(self.hosts))

            def worker(host: Host) -> Host:
                read_body = (not recon_only) and phase >= Phase.DETECT
                res = self.prober.http_probe(host.host, read_body=read_body)
                host.status_code = res.status_code
                host.http_url = res.final_url or res.url
                host.final_url = res.final_url
                host.server = res.server
                host.title = res.title
                host.content_length = res.content_length
                host.headers = res.headers
                if ports and host.ip:
                    host.open_ports = self.prober.scan_ports(host.ip, ports)
                if not recon_only and phase >= Phase.DETECT:
                    try:
                        self.detect.inspect(host, res)
                    except Exception as exc:  # noqa: BLE001
                        logger.debug("detect error %s: %s", host.host, exc)
                if not recon_only and phase >= Phase.EXPLOIT:
                    try:
                        self.exploit.run(host)
                    except Exception as exc:  # noqa: BLE001
                        logger.debug("exploit error %s: %s", host.host, exc)
                return host

            def on_result(_host, _res):
                progress.update(task, advance=1)

            from .util import run_threaded

            run_threaded(
                worker, self.hosts, self.config.threads, on_result,
                should_stop=self.cancel,
            )

    # --------------------------------------------------------------- helpers
    def _parse_ports(self) -> List[int]:
        ports: List[int] = []
        for chunk in (self.config.ports or "").split(","):
            chunk = chunk.strip()
            if chunk.isdigit():
                p = int(chunk)
                if 0 < p < 65536:
                    ports.append(p)
        return ports

    def _print_target_info(self) -> None:
        console.print(
            f"[bold {COLORS['info']}]Target:[/] "
            f"[bold {COLORS['primary']}]{self.root}[/]  "
            f"[{COLORS['muted']}](mode: {self.config.mode})[/]"
        )
        try:
            import socket

            ip = socket.gethostbyname(self.root)
            console.print(f"[bold {COLORS['info']}]Primary IP:[/] {ip}")
        except Exception:  # noqa: BLE001
            pass
        try:
            import whois

            info = whois.whois(self.root)
            if getattr(info, "registrar", None):
                console.print(f"[{COLORS['muted']}]Registrar: {info.registrar}[/]")
        except Exception:  # noqa: BLE001
            pass

    def _print_summary(self, meta: Dict) -> None:
        console.print()
        console.print(
            f"[bold {COLORS['primary']}]════════════ SCAN SUMMARY ════════════[/]"
        )
        live = [h for h in self.hosts if h.ips]
        console.print(f"[bold {COLORS['info']}]Target:[/] {self.root}")
        console.print(f"[bold {COLORS['info']}]Duration:[/] {meta['duration']}")
        console.print(f"[bold {COLORS['info']}]Candidates tried:[/] {meta['candidates']}")
        console.print(f"[bold {COLORS['info']}]Live hosts:[/] {len(live)}")

        if self.findings:
            counts: Dict[str, int] = {}
            for f in self.findings:
                counts[str(f.severity)] = counts.get(str(f.severity), 0) + 1
            console.print()
            console.print(f"[bold {COLORS['info']}]Findings by severity:[/]")
            for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
                if counts.get(sev):
                    color = SEVERITY_COLORS[sev]
                    console.print(f"  [{color}]{sev}[/]: {counts[sev]}")

            notable = [f for f in self.findings if f.severity >= Severity.MEDIUM]
            if notable:
                console.print()
                table = Table(
                    title=f"[bold {COLORS['warning']}]Notable findings[/]", box=None
                )
                table.add_column("Sev")
                table.add_column("Host", style=COLORS["secondary"])
                table.add_column("Finding")
                table.add_column("State")
                for f in notable[:40]:
                    color = SEVERITY_COLORS[str(f.severity)]
                    table.add_row(
                        f"[{color}]{f.severity}[/]",
                        f.host,
                        f.title,
                        "✔" if f.confirmed else "?",
                    )
                console.print(table)

        if live:
            console.print()
            table = Table(
                title=f"[bold {COLORS['primary']}]Live hosts[/]", box=None
            )
            table.add_column("Host", style=f"bold {COLORS['primary']}")
            table.add_column("IP")
            table.add_column("HTTP")
            table.add_column("Server")
            table.add_column("Tech")
            for h in sorted(live, key=lambda x: (-int(x.max_severity()), x.host))[:50]:
                table.add_row(
                    h.host,
                    h.ip or "—",
                    str(h.status_code or "no-http"),
                    (h.server or "—")[:24],
                    (", ".join(h.technologies) or "—")[:28],
                )
            console.print(table)
            if len(live) > 50:
                console.print(f"[{COLORS['muted']}]Showing 50 of {len(live)}[/]")
        console.print(
            f"[bold {COLORS['primary']}]═══════════════════════════════════════[/]"
        )
        console.print()
