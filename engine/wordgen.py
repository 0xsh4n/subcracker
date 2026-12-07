"""The smart wordlist / mutation engine.

Two modes:

*   :meth:`generate` - static expansion from seed words.  Used by the
    ``--generate-wordlist`` CLI and as the initial brute list when the user
    asks for smart mode but supplies no wordlist.

*   :meth:`mutate` - *feedback-driven* expansion.  Given the labels that
    actually resolved during recon, it learns the target's naming conventions
    (environment tags, numbering schemes, hyphenation) and emits high-signal
    candidates.  The pipeline runs this in a loop: resolve -> learn -> mutate
    -> resolve again, in the spirit of dnsgen / altdns / gotator.

Candidates are yielded in *priority order* (most likely to resolve first) so a
capped run still spends its budget on the best guesses.
"""

from __future__ import annotations

import itertools
import re
from typing import Iterable, Iterator, List, Optional, Sequence, Set

from .util import is_valid_label, tokenize

# --- Dictionaries ----------------------------------------------------------
ENVIRONMENTS: List[str] = [
    "dev", "development", "qa", "uat", "stage", "staging", "prod", "production",
    "test", "testing", "sandbox", "sbx", "demo", "preview", "preprod", "beta",
    "alpha", "canary", "int", "internal", "external", "ext", "local", "live",
    "release", "rc", "nonprod", "perf", "load",
]

# Environment tags we are confident enough about to *swap*, kept small so
# pattern mutation stays precise rather than exploding.
SWAP_ENVS: List[str] = [
    "dev", "qa", "uat", "stage", "staging", "prod", "production", "test",
    "sandbox", "demo", "preprod", "beta", "canary", "internal", "live",
]

INFRA: List[str] = [
    "api", "app", "apps", "admin", "portal", "dashboard", "console", "panel",
    "vpn", "git", "gitlab", "github", "jenkins", "ci", "cd", "jira", "confluence",
    "grafana", "kibana", "prometheus", "metrics", "vault", "consul", "nexus",
    "sonar", "registry", "docker", "harbor", "k8s", "kube", "rancher", "argo",
    "mail", "smtp", "imap", "pop", "webmail", "exchange", "ns", "ns1", "ns2",
    "dns", "ftp", "sftp", "ssh", "bastion", "jump", "db", "database", "mysql",
    "postgres", "pg", "redis", "mongo", "elastic", "es", "kafka", "rabbit",
    "cdn", "static", "assets", "media", "img", "images", "upload", "uploads",
    "download", "files", "cache", "proxy", "gateway", "gw", "lb", "edge",
    "auth", "sso", "login", "oauth", "idp", "id", "account", "accounts",
    "billing", "payment", "payments", "pay", "checkout", "shop", "store",
    "cart", "blog", "news", "docs", "help", "support", "status", "monitor",
    "logs", "log", "backup", "bak", "old", "new", "temp", "tmp", "v1", "v2",
    "v3", "api-v1", "api-v2", "mobile", "m", "web", "www2", "secure", "signin",
    "partner", "partners", "client", "clients", "customer", "crm", "erp", "hr",
    "intranet", "extranet", "corp", "office", "cloud", "aws", "azure", "gcp",
    "s3", "storage", "bucket", "data", "analytics", "report", "reports",
]

REGIONS: List[str] = [
    "us", "eu", "apac", "asia", "emea", "na", "sa", "east", "west", "north",
    "south", "central", "us-east-1", "us-east-2", "us-west-1", "us-west-2",
    "eu-west-1", "eu-central-1", "ap-south-1", "ap-southeast-1", "uk", "de",
    "fr", "in", "jp", "sg", "au", "ca", "br",
]

_NUM_RE = re.compile(r"\d+")


class SmartWordlistEngine:
    def __init__(self, root: str = "") -> None:
        self.root = root
        self._env_set: Set[str] = set(ENVIRONMENTS)
        self._infra_set: Set[str] = set(INFRA)
        self._region_set: Set[str] = set(REGIONS)
        # Patterns observed from live hosts, used to bias future rounds.
        self.learned_tokens: Set[str] = set()

    # ------------------------------------------------------------------ learn
    def learn(self, labels: Iterable[str]) -> None:
        """Record word-tokens seen in resolving labels for later reuse."""
        for label in labels:
            for tok in tokenize(label):
                if tok.isdigit() or len(tok) < 2:
                    continue
                self.learned_tokens.add(tok)

    # --------------------------------------------------------- static expand
    def generate(self, seeds: Sequence[str], cap: int = 100_000) -> Iterator[str]:
        """Yield up to ``cap`` unique, valid candidates expanded from seeds."""
        tokens = self._clean_tokens(seeds)
        if not tokens:
            raise ValueError("Provide at least one valid seed word")
        yield from self._bounded(self._static_candidates(tokens), cap)

    def generate_to_file(
        self, seeds: Sequence[str], output_path: str, cap: int = 100_000
    ) -> int:
        written = 0
        with open(output_path, "w", encoding="utf-8") as fh:
            for candidate in self.generate(seeds, cap):
                fh.write(candidate + "\n")
                written += 1
        return written

    # ------------------------------------------------------ feedback mutate
    def mutate(
        self,
        live_labels: Sequence[str],
        base_tokens: Optional[Sequence[str]] = None,
        cap: int = 50_000,
    ) -> List[str]:
        """Return prioritized mutations derived from resolving labels."""
        live = [l for l in {self._clean(l) for l in live_labels} if l]
        self.learn(live)
        extra = self._clean_tokens(base_tokens or [])
        return list(self._bounded(self._mutation_candidates(live, extra), cap))

    # ---------------------------------------------------------- generators
    def _static_candidates(self, tokens: List[str]) -> Iterator[str]:
        # 1. the seeds themselves
        yield from tokens
        # 2. common infra words on their own (useful even with one seed)
        yield from INFRA
        # 3. each seed decorated with environments
        for tok in tokens:
            for env in ENVIRONMENTS:
                yield f"{tok}-{env}"
                yield f"{env}-{tok}"
                yield f"{env}.{tok}"
                yield f"{tok}.{env}"
            yield from self._number_variants(tok)
            for infra in INFRA:
                yield f"{tok}-{infra}"
                yield f"{infra}-{tok}"
            for region in REGIONS:
                yield f"{tok}-{region}"
                yield f"{region}-{tok}"
        # 4. infra decorated with environments
        for infra in INFRA:
            for env in SWAP_ENVS:
                yield f"{infra}-{env}"
                yield f"{env}-{infra}"
            yield from self._number_variants(infra)
        # 5. pairwise joins of seeds (can be large -> last)
        for a, b in itertools.permutations(tokens, 2):
            yield f"{a}-{b}"
            yield f"{a}{b}"
            yield f"{a}.{b}"

    def _mutation_candidates(
        self, live: List[str], extra_tokens: List[str]
    ) -> Iterator[str]:
        # Tier 1 (highest signal): transform the hosts we KNOW exist, with the
        # most predictive transforms first so a capped run keeps the best ones.
        for label in live:  # 1a: swap an environment tag (api-dev -> api-prod)
            yield from self._env_swaps(label)
        for label in live:  # 1b: walk existing numbers (web01 -> web02)
            yield from self._number_walks(label)
        for label in live:  # 1c: decorate whole labels + number pads
            yield from self._decorate(label)
        # Tier 2: learned word-tokens decorated with env + infra.
        words = sorted(self.learned_tokens | set(extra_tokens))
        for tok in words:
            for env in SWAP_ENVS:
                yield f"{tok}-{env}"
                yield f"{env}-{tok}"
                yield f"{env}.{tok}"
            yield from self._number_variants(tok)
        # Tier 3: pair learned tokens with infra words.
        for tok in words:
            for infra in INFRA:
                if infra == tok:
                    continue
                yield f"{tok}-{infra}"
                yield f"{infra}-{tok}"
        # Tier 4: regionalize learned tokens.
        for tok in words:
            for region in REGIONS:
                yield f"{tok}-{region}"
                yield f"{region}.{tok}"

    # --------------------------------------------------------------- helpers
    def _number_walks(self, label: str) -> Iterator[str]:
        """Walk existing numbers up and down, preserving zero-padding width."""
        for m in _NUM_RE.finditer(label):
            width = len(m.group(0))
            n = int(m.group(0))
            for delta in (-3, -2, -1, 1, 2, 3, 4, 5, 10):
                k = n + delta
                if k < 0:
                    continue
                rep = str(k).zfill(width)
                yield label[: m.start()] + rep + label[m.end() :]

    def _number_variants(self, token: str) -> Iterator[str]:
        for i in range(1, 6):
            yield f"{token}{i}"
            yield f"{token}0{i}"
            yield f"{token}-{i}"
            yield f"{token}-0{i}"

    def _env_swaps(self, label: str) -> Iterator[str]:
        """Replace an environment tag in a label with the other environments."""
        # ...embedded in a hyphen-delimited label (api-dev -> api-prod).
        segs = label.split("-")
        for i, seg in enumerate(segs):
            if seg in self._env_set:
                for env in SWAP_ENVS:
                    if env != seg:
                        yield "-".join(segs[:i] + [env] + segs[i + 1 :])
        # ...as its own dotted label (dev.api -> prod.api).
        dsegs = label.split(".")
        for i, seg in enumerate(dsegs):
            if seg in self._env_set:
                for env in SWAP_ENVS:
                    if env != seg:
                        yield ".".join(dsegs[:i] + [env] + dsegs[i + 1 :])

    def _decorate(self, label: str) -> Iterator[str]:
        """Decorate a whole label with environments, and pad if it has no digit."""
        for env in SWAP_ENVS:
            yield f"{label}-{env}"
            yield f"{env}-{label}"
            yield f"{env}.{label}"
        if not any(c.isdigit() for c in label):
            yield from self._number_variants(label)

    def _clean(self, value: str) -> str:
        value = (value or "").strip().lower().rstrip(".")
        # Reduce a full host to its label portion relative to the root.
        if self.root and value.endswith("." + self.root):
            value = value[: -(len(self.root) + 1)]
        return value

    def _clean_tokens(self, seeds: Iterable[str]) -> List[str]:
        out: List[str] = []
        seen: Set[str] = set()
        for seed in seeds:
            seed = self._clean(seed)
            if seed and seed not in seen and is_valid_label(seed):
                seen.add(seed)
                out.append(seed)
        return out

    def _bounded(self, candidates: Iterable[str], cap: int) -> Iterator[str]:
        seen: Set[str] = set()
        emitted = 0
        for cand in candidates:
            cand = cand.lower().strip(".-")
            if not cand or cand in seen or not is_valid_label(cand):
                continue
            seen.add(cand)
            emitted += 1
            yield cand
            if emitted >= cap:
                return
