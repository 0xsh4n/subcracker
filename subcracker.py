#!/usr/bin/env python3

############################################################################
#        SubCracker - Offensive Recon Pipeline (recon -> detect -> exploit) #
#                       https://github.com/0xsh4n/subcracker                #
############################################################################

"""Command-line entry point.

This thin layer translates argparse into a :class:`engine.models.ScanConfig`
and drives :class:`engine.pipeline.Pipeline`.  All real work lives in the
``engine`` package so the CLI, the web console and any tests share one code
path.
"""

import argparse
import os
import sys

from engine import __version__
from engine.console import banner, configure_logging, console, COLORS
from engine.models import ScanConfig
from engine.pipeline import Pipeline
from engine.wordgen import SmartWordlistEngine


def parse_arguments():
    parser = argparse.ArgumentParser(
        description="SubCracker - escalating recon pipeline for bug bounty hunters",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
        epilog=(
            "Examples:\n"
            "  subcracker.py -u target.com --mode full --passive --smart --report\n"
            "  subcracker.py -u target.com --mode detect --passive -w wordlist.txt\n"
            "  subcracker.py -u target.com --mode exploit --active --report\n"
            "  subcracker.py --generate-wordlist out.txt --seed-words acme portal\n"
        ),
    )

    core = parser.add_argument_group("target")
    core.add_argument("-u", "--url", help="Target URL or domain")
    core.add_argument(
        "--mode",
        choices=["recon", "detect", "exploit", "full"],
        default="recon",
        help="How far to escalate (full == recon+detect+exploit)",
    )
    core.add_argument("-o", "--output-dir", default="output", help="Output directory")
    core.add_argument("-t", "--threads", type=int, default=50, help="Threads (1-200)")
    core.add_argument("--timeout", type=float, default=3.0, help="HTTP/DNS timeout (s)")
    core.add_argument("--dns-servers", nargs="+", help="Custom DNS servers")
    core.add_argument("--user-agent", help="Custom User-Agent")
    core.add_argument(
        "--ignore-ssl-errors", action="store_true", help="Ignore TLS cert errors"
    )

    recon = parser.add_argument_group("recon")
    recon.add_argument(
        "-w", "--wordlist", nargs="+", help="One or more subdomain wordlists"
    )
    recon.add_argument(
        "--passive",
        action="store_true",
        help="Query passive OSINT sources (crt.sh, HackerTarget, OTX, RapidDNS, Anubis)",
    )
    recon.add_argument(
        "--crawl", action="store_true", help="Crawl the site for subdomain hints"
    )
    recon.add_argument("--crawl-depth", type=int, default=2, help="Crawl depth (1-5)")
    recon.add_argument("--crawl-timeout", type=float, default=5.0, help="Crawl timeout")
    recon.add_argument(
        "--max-crawl-urls", type=int, default=500, help="Max URLs to crawl (10-2000)"
    )

    smart = parser.add_argument_group("smart wordlist engine")
    smart.add_argument(
        "--smart",
        action="store_true",
        help="Enable the feedback-driven mutation engine (learn from live hosts)",
    )
    smart.add_argument(
        "--mutation-rounds",
        type=int,
        default=2,
        help="Resolve->learn->mutate rounds for smart mode (0-5)",
    )
    smart.add_argument(
        "--max-generated", type=int, default=100000, help="Cap per generation pass"
    )
    smart.add_argument(
        "--generate-wordlist",
        metavar="OUTPUT",
        help="Generate a wordlist and exit. With -u, builds a TARGET-SPECIFIC "
        "list (OSINT + Wayback + optional scrape); otherwise expands --seed-words",
    )
    smart.add_argument(
        "--seed-words", nargs="*", default=[], help="Seed words for the generator"
    )
    smart.add_argument(
        "--no-wayback",
        action="store_true",
        help="Disable the Wayback Machine source during target wordlist generation",
    )
    smart.add_argument(
        "--scrape",
        action="store_true",
        help="Scrape the live site for vocabulary during target wordlist generation",
    )

    scan = parser.add_argument_group("detect")
    scan.add_argument(
        "--ports", default="80,443,8080,8443", help="Ports to scan on live hosts"
    )
    scan.add_argument(
        "--check-takeover",
        action="store_true",
        help="(compat) enable takeover detection; implies --mode detect",
    )

    exploit = parser.add_argument_group("exploit")
    exploit.add_argument(
        "--active",
        action="store_true",
        help="Active, non-destructive probing of sensitive paths + reflection",
    )
    exploit.add_argument(
        "--rate-limit",
        type=float,
        default=0.0,
        help="Seconds between active probes per worker (politeness)",
    )

    out = parser.add_argument_group("output")
    out.add_argument(
        "--report", action="store_true", help="Generate an HTML report"
    )
    out.add_argument(
        "-v", "--verbose", action="count", default=0, help="-v / -vv verbosity"
    )
    out.add_argument(
        "--version", action="version", version=f"SubCracker v{__version__}"
    )

    web = parser.add_argument_group("web console")
    web.add_argument("--web", action="store_true", help="Start the local web console")
    web.add_argument("--web-host", default="127.0.0.1", help="Web bind address")
    web.add_argument("--web-port", type=int, default=8765, help="Web port")

    return parser.parse_args()


def config_from_args(args) -> ScanConfig:
    mode = args.mode
    # Backwards-compatible aliases.
    if args.check_takeover and mode == "recon":
        mode = "detect"
    if args.active and mode in ("recon", "detect"):
        mode = "exploit"
    return ScanConfig(
        target=args.url or "",
        output_dir=args.output_dir,
        mode=mode,
        threads=args.threads,
        timeout=args.timeout,
        dns_servers=args.dns_servers or [],
        user_agent=args.user_agent
        or f"SubCracker/{__version__} (+https://github.com/0xsh4n/subcracker)",
        verify_ssl=not args.ignore_ssl_errors,
        verbose=args.verbose,
        wordlist_files=args.wordlist or [],
        passive=args.passive,
        crawl=args.crawl,
        crawl_depth=args.crawl_depth,
        crawl_timeout=args.crawl_timeout,
        max_crawl_urls=args.max_crawl_urls,
        smart=args.smart,
        mutation_rounds=args.mutation_rounds,
        max_generated=args.max_generated,
        seed_words=[s.lower() for s in (args.seed_words or [])],
        ports=args.ports,
        active=args.active,
        rate_limit=max(0.0, args.rate_limit),
        report=args.report,
    )


def main():
    args = None
    try:
        args = parse_arguments()
        configure_logging(args.verbose)

        if args.web:
            from webui import run_web

            run_web(args.web_host, args.web_port, args.output_dir)
            return

        if args.generate_wordlist:
            out_dir = os.path.dirname(args.generate_wordlist) or "."
            os.makedirs(out_dir, exist_ok=True)
            cap = max(1, args.max_generated)

            if args.url:
                # Target-specific: harvest real tokens for THIS domain, then mutate.
                from engine.harvest import TargetHarvester
                from engine.util import normalize_domain

                ua = (
                    args.user_agent
                    or f"SubCracker/{__version__} (+https://github.com/0xsh4n/subcracker)"
                )
                harvester = TargetHarvester(
                    normalize_domain(args.url),
                    user_agent=ua,
                    verify_ssl=not args.ignore_ssl_errors,
                    timeout=max(8.0, args.timeout),
                    verbose=args.verbose,
                )
                console.print(
                    f"[bold {COLORS['info']}]Building target-specific wordlist for "
                    f"[bold {COLORS['primary']}]{harvester.root}[/]...[/]"
                )
                stats = harvester.generate_to_file(
                    args.generate_wordlist,
                    cap=cap,
                    use_passive=True,
                    use_wayback=not args.no_wayback,
                    use_scrape=args.scrape or args.crawl,
                )
                console.print(
                    f"[bold {COLORS['success']}]Generated {stats['written']:,} "
                    f"candidates -> {args.generate_wordlist}[/]"
                )
                console.print(
                    f"[{COLORS['muted']}]Sourced from {stats['hosts']} known hosts, "
                    f"{stats['real_labels']} real labels, "
                    f"{stats['vocab']} target words[/]"
                )
            else:
                engine = SmartWordlistEngine()
                written = engine.generate_to_file(
                    args.seed_words, args.generate_wordlist, cap
                )
                console.print(
                    f"[bold {COLORS['success']}]Generated {written:,} unique "
                    f"candidates -> {args.generate_wordlist}[/]"
                )
            return

        if not args.url:
            raise ValueError(
                "--url is required unless --web or --generate-wordlist is used"
            )

        banner()
        config = config_from_args(args)
        Pipeline(config).run()

    except KeyboardInterrupt:
        console.print(f"\n[bold {COLORS['error']}]Interrupted by user.[/]")
        sys.exit(1)
    except ValueError as exc:
        console.print(f"[bold {COLORS['error']}]Error: {exc}[/]")
        sys.exit(1)
    except Exception as exc:  # noqa: BLE001
        console.print(f"[bold {COLORS['error']}]An error occurred: {exc}[/]")
        if args and args.verbose > 1:
            import traceback

            console.print(traceback.format_exc())
        sys.exit(1)


if __name__ == "__main__":
    main()
