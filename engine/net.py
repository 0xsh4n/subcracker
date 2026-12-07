"""Network primitives: DNS resolution, HTTP probing and port scanning.

A single :class:`Prober` is shared by every phase so connection pools and the
DNS resolver are reused.  All methods are defensive: they never raise, they
return ``None``/empty on failure, so worker threads stay alive.
"""

from __future__ import annotations

import re
import socket
import time
from typing import Dict, List, Optional

import dns.exception
import dns.resolver
import requests
import urllib3

from .console import logger

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_MAX_BODY = 262_144  # 256 KB cap on any body we read into memory


class HttpResult:
    """Lightweight container for one HTTP response."""

    __slots__ = (
        "ok",
        "status_code",
        "url",
        "final_url",
        "headers",
        "server",
        "title",
        "body",
        "content_length",
        "error",
    )

    def __init__(self) -> None:
        self.ok = False
        self.status_code: Optional[int] = None
        self.url: Optional[str] = None
        self.final_url: Optional[str] = None
        self.headers: Dict[str, str] = {}
        self.server: Optional[str] = None
        self.title: Optional[str] = None
        self.body: str = ""
        self.content_length: Optional[int] = None
        self.error: Optional[str] = None


class Prober:
    def __init__(
        self,
        dns_servers: List[str],
        timeout: float,
        user_agent: str,
        verify_ssl: bool,
        threads: int = 50,
    ) -> None:
        self.timeout = timeout
        self.resolver = dns.resolver.Resolver(configure=False)
        self.resolver.nameservers = dns_servers or ["8.8.8.8", "1.1.1.1"]
        self.resolver.timeout = timeout
        self.resolver.lifetime = timeout

        self.session = requests.Session()
        self.session.headers.update({"User-Agent": user_agent})
        self.session.verify = verify_ssl
        adapter = requests.adapters.HTTPAdapter(
            max_retries=1,
            pool_connections=max(10, threads),
            pool_maxsize=max(10, threads),
        )
        self.session.mount("http://", adapter)
        self.session.mount("https://", adapter)

    # -- DNS ----------------------------------------------------------------
    def resolve_a(self, host: str, retry: bool = True) -> List[str]:
        try:
            answers = self.resolver.resolve(host, "A")
            return [str(a) for a in answers]
        except (
            dns.resolver.NXDOMAIN,
            dns.resolver.NoAnswer,
            dns.resolver.NoNameservers,
        ):
            return []
        except dns.exception.Timeout:
            if retry:
                time.sleep(0.4)
                return self.resolve_a(host, retry=False)
            return []
        except Exception as exc:  # noqa: BLE001
            logger.debug("A lookup failed for %s: %s", host, exc)
            return []

    def resolve_cname(self, host: str) -> Optional[str]:
        try:
            answers = self.resolver.resolve(host, "CNAME")
            return str(answers[0]).rstrip(".")
        except (
            dns.resolver.NXDOMAIN,
            dns.resolver.NoAnswer,
            dns.resolver.NoNameservers,
            dns.exception.Timeout,
        ):
            return None
        except Exception as exc:  # noqa: BLE001
            logger.debug("CNAME lookup failed for %s: %s", host, exc)
            return None

    def host_resolves(self, host: str) -> bool:
        """Does the host resolve at all (used for takeover dangling checks)?"""
        if self.resolve_a(host):
            return True
        try:
            socket.gethostbyname(host)
            return True
        except Exception:  # noqa: BLE001
            return False

    # -- HTTP ---------------------------------------------------------------
    def http_probe(self, host: str, read_body: bool = True) -> HttpResult:
        """Probe HTTPS then HTTP for a bare host."""
        for scheme in ("https", "http"):
            res = self.fetch(f"{scheme}://{host}", read_body=read_body)
            if res.ok or res.status_code is not None:
                return res
        return HttpResult()

    def fetch(
        self,
        url: str,
        read_body: bool = True,
        allow_redirects: bool = True,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> HttpResult:
        res = HttpResult()
        res.url = url
        try:
            response = self.session.get(
                url,
                timeout=self.timeout,
                allow_redirects=allow_redirects,
                headers=extra_headers,
                stream=True,
            )
            res.ok = True
            res.status_code = response.status_code
            res.final_url = response.url
            res.headers = {k.lower(): v for k, v in response.headers.items()}
            res.server = response.headers.get("Server")
            if read_body:
                raw = response.raw.read(_MAX_BODY, decode_content=True) or b""
                text = raw.decode(response.encoding or "utf-8", errors="ignore")
                res.body = text
                res.content_length = len(raw)
                m = _TITLE_RE.search(text)
                if m:
                    res.title = re.sub(r"\s+", " ", m.group(1)).strip()[:160]
            else:
                cl = response.headers.get("Content-Length")
                res.content_length = int(cl) if cl and cl.isdigit() else None
            response.close()
        except requests.exceptions.RequestException as exc:
            res.error = str(exc)
        except Exception as exc:  # noqa: BLE001
            res.error = str(exc)
            logger.debug("HTTP fetch failed for %s: %s", url, exc)
        return res

    # -- Ports --------------------------------------------------------------
    def scan_ports(self, ip: str, ports: List[int], timeout: float = 1.0) -> List[int]:
        open_ports: List[int] = []
        for port in ports:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(timeout)
                if sock.connect_ex((ip, port)) == 0:
                    open_ports.append(port)
                sock.close()
            except (socket.error, OverflowError, ValueError):
                pass
            except Exception as exc:  # noqa: BLE001
                logger.debug("port scan error %s:%s %s", ip, port, exc)
        return open_ports

    def close(self) -> None:
        try:
            self.session.close()
        except Exception:  # noqa: BLE001
            pass
