"""Target-specific wordlist generation.

Given a domain, :class:`TargetHarvester` collects real tokens that belong to
*that* target -- known subdomains from passive DNS / certificate transparency,
historical hostnames and path words from the Wayback Machine, and vocabulary
scraped from the live site -- then feeds them through the smart mutation engine
to produce a wordlist tuned to the target rather than a generic dictionary.

Output ordering (so a capped list keeps the best guesses):
  1. real labels already observed for the target  (highest signal)
  2. mutations of those labels (env swaps, number walks, infra/region)
  3. target vocabulary expanded with environment/infra affixes
"""

from __future__ import annotations

from typing import Callable, Dict, List, Optional, Set

from . import sources
from .console import COLORS, console, logger
from .util import dedupe_keep_order, is_valid_label, root_domain
from .wordgen import SmartWordlistEngine


class HarvestResult:
    def __init__(self) -> None:
        self.hosts: Set[str] = set()
        self.labels: Set[str] = set()
        self.words: Set[str] = set()

    def summary(self) -> str:
        return (
            f"{len(self.hosts)} hosts, {len(self.labels)} labels, "
            f"{len(self.words)} words"
        )


class TargetHarvester:
    def __init__(
        self,
        target: str,
        user_agent: str,
        verify_ssl: bool = True,
        timeout: float = 8.0,
        verbose: int = 0,
    ) -> None:
        self.root = root_domain(target)
        self.ua = user_agent
        self.verify = verify_ssl
        self.timeout = timeout
        self.verbose = verbose

    # ------------------------------------------------------------- collect
    def collect(
        self,
        use_passive: bool = True,
        use_wayback: bool = True,
        use_scrape: bool = False,
        progress: Optional[Callable[[str], None]] = None,
    ) -> HarvestResult:
        result = HarvestResult()

        def say(msg: str) -> None:
            if progress:
                progress(msg)
            else:
                console.print(f"[{COLORS['muted']}]{msg}[/]")

        if use_passive:
            say("Querying passive DNS / certificate transparency...")
            hosts = sources.passive_hosts(
                self.root, self.ua, self.verify, self.timeout, self.verbose
            )
            result.hosts |= hosts
            result.labels |= sources.hosts_to_labels(hosts, self.root)
            say(f"Passive sources: {len(hosts)} hosts")

        if use_wayback:
            say("Querying the Wayback Machine for historical URLs...")
            try:
                wb_hosts, wb_words = sources.wayback(
                    self.root, self.ua, self.verify, self.timeout
                )
                result.hosts |= wb_hosts
                result.labels |= sources.hosts_to_labels(wb_hosts, self.root)
                result.words |= wb_words
                say(f"Wayback: {len(wb_hosts)} hosts, {len(wb_words)} path words")
            except Exception as exc:  # noqa: BLE001
                logger.debug("wayback error: %s", exc)

        if use_scrape:
            say("Scraping the live site for vocabulary...")
            try:
                start = "https://" + self.root
                sc_words, sc_labels = sources.scrape_words(
                    start, self.root, self.ua, self.verify, max(6.0, self.timeout)
                )
                result.words |= sc_words
                result.labels |= sc_labels
                say(f"Scrape: {len(sc_words)} words, {len(sc_labels)} labels")
            except Exception as exc:  # noqa: BLE001
                logger.debug("scrape error: %s", exc)

        # Tokens from the labels themselves are strong, target-specific seeds.
        result.words |= sources.label_word_tokens(result.labels)
        # The registrable name is always a useful seed.
        result.words.add(self.root.split(".")[0])
        return result

    # ------------------------------------------------------------- build
    def build_wordlist(self, result: HarvestResult, cap: int = 100_000) -> List[str]:
        engine = SmartWordlistEngine(root=self.root)
        real = sorted(l for l in result.labels if is_valid_label(l))
        engine.learn(real)

        ordered: List[str] = list(real)

        # Mutations of real labels (treat observed labels as "live").
        base_words = sorted(result.words)
        if real:
            ordered.extend(engine.mutate(real, base_tokens=base_words, cap=cap))

        # Expand the target vocabulary with env/infra affixes.
        seeds = base_words or [self.root.split(".")[0]]
        try:
            ordered.extend(engine.generate(seeds, cap=cap))
        except ValueError:
            pass

        deduped = [w for w in dedupe_keep_order(ordered) if is_valid_label(w)]
        return deduped[:cap]

    def generate_to_file(
        self,
        output_path: str,
        cap: int = 100_000,
        use_passive: bool = True,
        use_wayback: bool = True,
        use_scrape: bool = False,
        progress: Optional[Callable[[str], None]] = None,
    ) -> Dict[str, int]:
        result = self.collect(use_passive, use_wayback, use_scrape, progress)
        words = self.build_wordlist(result, cap)
        with open(output_path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(words) + ("\n" if words else ""))
        return {
            "written": len(words),
            "real_labels": len(result.labels),
            "hosts": len(result.hosts),
            "vocab": len(result.words),
        }
