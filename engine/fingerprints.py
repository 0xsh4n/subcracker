"""Static signature data used by the detect and exploit phases.

Nothing here performs I/O; it is pure data so it can be reviewed and extended
easily.  The takeover signatures are a curated subset in the spirit of the
``can-i-take-over-xyz`` project.
"""

from __future__ import annotations

from typing import Dict, List

# ---------------------------------------------------------------------------
# Subdomain-takeover fingerprints
# ---------------------------------------------------------------------------
# Each entry:
#   service     : human name of the backing service
#   cnames      : substrings that may appear in the CNAME chain
#   fingerprints: strings in the HTTP body that indicate an *unclaimed* target
#   vulnerable  : False means "fingerprint exists but edge-cases make it
#                 non-trivial" (reported as needs-verification rather than
#                 confirmed)
TAKEOVER_SIGNATURES: List[Dict] = [
    {
        "service": "AWS/S3 Bucket",
        "cnames": ["s3.amazonaws.com", "s3-website", ".s3."],
        "fingerprints": ["The specified bucket does not exist", "NoSuchBucket"],
        "vulnerable": True,
    },
    {
        "service": "GitHub Pages",
        "cnames": ["github.io", "github.map.fastly.net"],
        "fingerprints": [
            "There isn't a GitHub Pages site here.",
            "For root URLs (like http://example.com/) you must provide an index.html file",
        ],
        "vulnerable": True,
    },
    {
        "service": "Heroku",
        "cnames": ["herokuapp.com", "herokudns.com", "herokussl.com"],
        "fingerprints": ["No such app", "herokucdn.com/error-pages/no-such-app.html"],
        "vulnerable": True,
    },
    {
        "service": "Microsoft Azure",
        "cnames": [
            "azurewebsites.net",
            "cloudapp.net",
            "cloudapp.azure.com",
            "trafficmanager.net",
            "blob.core.windows.net",
            "azure-api.net",
            "azureedge.net",
            "azurecontainer.io",
        ],
        "fingerprints": [
            "404 Web Site not found",
            "The specified blob does not exist",
        ],
        "vulnerable": True,
    },
    {
        "service": "Shopify",
        "cnames": ["myshopify.com"],
        "fingerprints": [
            "Sorry, this shop is currently unavailable.",
            "Only one step left!",
        ],
        "vulnerable": True,
    },
    {
        "service": "Fastly",
        "cnames": ["fastly.net"],
        "fingerprints": ["Fastly error: unknown domain"],
        "vulnerable": True,
    },
    {
        "service": "Zendesk",
        "cnames": ["zendesk.com"],
        "fingerprints": ["Help Center Closed", "this help center no longer exists"],
        "vulnerable": True,
    },
    {
        "service": "Unbounce",
        "cnames": ["unbouncepages.com"],
        "fingerprints": ["The requested URL was not found on this server."],
        "vulnerable": True,
    },
    {
        "service": "Tumblr",
        "cnames": ["domains.tumblr.com"],
        "fingerprints": [
            "Whatever you were looking for doesn't currently exist at this address.",
            "There's nothing here.",
        ],
        "vulnerable": True,
    },
    {
        "service": "WordPress.com",
        "cnames": ["wordpress.com"],
        "fingerprints": ["Do you want to register"],
        "vulnerable": True,
    },
    {
        "service": "Pantheon",
        "cnames": ["pantheonsite.io"],
        "fingerprints": ["The gods are wise", "404 error unknown site"],
        "vulnerable": True,
    },
    {
        "service": "Ghost",
        "cnames": ["ghost.io"],
        "fingerprints": ["The thing you were looking for is no longer here"],
        "vulnerable": True,
    },
    {
        "service": "Surge.sh",
        "cnames": ["surge.sh"],
        "fingerprints": ["project not found"],
        "vulnerable": True,
    },
    {
        "service": "Bitbucket",
        "cnames": ["bitbucket.io"],
        "fingerprints": ["Repository not found"],
        "vulnerable": True,
    },
    {
        "service": "Netlify",
        "cnames": ["netlify.app", "netlify.com"],
        "fingerprints": ["Not Found - Request ID", "Not found - Netlify"],
        "vulnerable": False,
    },
    {
        "service": "Readthedocs",
        "cnames": ["readthedocs.io"],
        "fingerprints": ["unknown to Read the Docs"],
        "vulnerable": True,
    },
    {
        "service": "Cargo Collective",
        "cnames": ["cargocollective.com"],
        "fingerprints": ["404 Not Found"],
        "vulnerable": False,
    },
    {
        "service": "Helpjuice",
        "cnames": ["helpjuice.com"],
        "fingerprints": ["We could not find what you're looking for."],
        "vulnerable": True,
    },
    {
        "service": "Helpscout",
        "cnames": ["helpscoutdocs.com"],
        "fingerprints": ["No settings were found for this company:"],
        "vulnerable": True,
    },
    {
        "service": "Tilda",
        "cnames": ["tilda.ws"],
        "fingerprints": ["Please renew your subscription"],
        "vulnerable": True,
    },
]

# ---------------------------------------------------------------------------
# Technology fingerprints
# ---------------------------------------------------------------------------
# Header-value substrings -> technology label.
TECH_HEADERS: Dict[str, List[str]] = {
    "server": [
        "nginx",
        "apache",
        "microsoft-iis",
        "cloudflare",
        "openresty",
        "litespeed",
        "gunicorn",
        "caddy",
        "envoy",
        "jetty",
        "tomcat",
        "kestrel",
    ],
    "x-powered-by": [
        "php",
        "asp.net",
        "express",
        "next.js",
        "servlet",
        "django",
    ],
    "x-generator": ["drupal"],
    "x-drupal-cache": ["drupal"],
    "x-aspnet-version": ["asp.net"],
    "x-amz-request-id": ["aws"],
    "x-served-by": ["fastly/varnish"],
}

# Body substrings -> technology label (lower-cased comparison).
TECH_BODY: Dict[str, str] = {
    "wp-content": "WordPress",
    "wp-includes": "WordPress",
    '/sites/default/files': "Drupal",
    "joomla": "Joomla",
    "__next_data__": "Next.js",
    "ng-version": "Angular",
    "data-reactroot": "React",
    "data-reactid": "React",
    "csrf-param": "Ruby on Rails",
    "x-grafana": "Grafana",
    "jenkins": "Jenkins",
    "phpmyadmin": "phpMyAdmin",
    "window.gitlab": "GitLab",
    "atlassian": "Atlassian",
}

# ---------------------------------------------------------------------------
# Interesting ports -> likely service (used to annotate port-scan output)
# ---------------------------------------------------------------------------
PORT_SERVICES: Dict[int, str] = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    1433: "MSSQL",
    1521: "Oracle",
    2375: "Docker API",
    3000: "Dev/Grafana",
    3306: "MySQL",
    3389: "RDP",
    5000: "Dev/Flask",
    5432: "PostgreSQL",
    5601: "Kibana",
    5984: "CouchDB",
    6379: "Redis",
    8080: "HTTP-alt",
    8443: "HTTPS-alt",
    8500: "Consul",
    8888: "HTTP-alt",
    9000: "SonarQube/PHP-FPM",
    9200: "Elasticsearch",
    9300: "Elasticsearch",
    11211: "Memcached",
    15672: "RabbitMQ",
    27017: "MongoDB",
}

# ---------------------------------------------------------------------------
# Security headers we flag as missing (header -> short rationale)
# ---------------------------------------------------------------------------
SECURITY_HEADERS: Dict[str, str] = {
    "strict-transport-security": "no HSTS (TLS downgrade risk)",
    "content-security-policy": "no CSP (XSS mitigation missing)",
    "x-frame-options": "clickjacking not mitigated",
    "x-content-type-options": "MIME sniffing not disabled",
    "referrer-policy": "referrer leakage",
}

# ---------------------------------------------------------------------------
# Sensitive paths for the *active* probing stage.
# ---------------------------------------------------------------------------
# Each entry:
#   path        : URL path to request
#   title       : human label
#   severity    : one of INFO/LOW/MEDIUM/HIGH/CRITICAL
#   signatures  : body/text markers that CONFIRM a real exposure (not a soft 404)
#   needs_200   : require a 2xx before even considering the signatures
SENSITIVE_PATHS: List[Dict] = [
    {
        "path": "/.git/HEAD",
        "title": "Exposed .git repository",
        "severity": "HIGH",
        "signatures": ["ref:"],
        "needs_200": True,
    },
    {
        "path": "/.git/config",
        "title": "Exposed .git config",
        "severity": "HIGH",
        "signatures": ["[core]", "repositoryformatversion"],
        "needs_200": True,
    },
    {
        "path": "/.env",
        "title": "Exposed .env file",
        "severity": "CRITICAL",
        "signatures": ["APP_KEY=", "DB_PASSWORD=", "SECRET", "API_KEY="],
        "needs_200": True,
    },
    {
        "path": "/.svn/entries",
        "title": "Exposed .svn metadata",
        "severity": "MEDIUM",
        "signatures": ["dir", "svn:"],
        "needs_200": True,
    },
    {
        "path": "/.DS_Store",
        "title": "Exposed .DS_Store",
        "severity": "LOW",
        "signatures": ["Bud1"],
        "needs_200": True,
    },
    {
        "path": "/server-status",
        "title": "Apache server-status exposed",
        "severity": "MEDIUM",
        "signatures": ["Apache Server Status", "Server uptime"],
        "needs_200": True,
    },
    {
        "path": "/actuator",
        "title": "Spring Boot actuator exposed",
        "severity": "MEDIUM",
        "signatures": ['"_links"', '"health"', '"self"'],
        "needs_200": True,
    },
    {
        "path": "/actuator/env",
        "title": "Spring actuator /env (secrets) exposed",
        "severity": "HIGH",
        "signatures": ['"propertySources"', '"systemEnvironment"'],
        "needs_200": True,
    },
    {
        "path": "/phpinfo.php",
        "title": "phpinfo() exposed",
        "severity": "MEDIUM",
        "signatures": ["PHP Version", "phpinfo()"],
        "needs_200": True,
    },
    {
        "path": "/.well-known/security.txt",
        "title": "security.txt present",
        "severity": "INFO",
        "signatures": ["Contact:"],
        "needs_200": True,
    },
    {
        "path": "/swagger-ui.html",
        "title": "Swagger UI exposed",
        "severity": "LOW",
        "signatures": ["swagger-ui", "Swagger UI"],
        "needs_200": True,
    },
    {
        "path": "/api/swagger.json",
        "title": "Swagger/OpenAPI spec exposed",
        "severity": "LOW",
        "signatures": ['"swagger"', '"openapi"', '"paths"'],
        "needs_200": True,
    },
    {
        "path": "/.aws/credentials",
        "title": "Exposed AWS credentials file",
        "severity": "CRITICAL",
        "signatures": ["aws_access_key_id", "aws_secret_access_key"],
        "needs_200": True,
    },
    {
        "path": "/config.json",
        "title": "Exposed config.json",
        "severity": "MEDIUM",
        "signatures": ['"password"', '"secret"', '"apiKey"', '"token"'],
        "needs_200": True,
    },
    {
        "path": "/.npmrc",
        "title": "Exposed .npmrc (may contain tokens)",
        "severity": "HIGH",
        "signatures": ["_authToken", "registry="],
        "needs_200": True,
    },
    {
        "path": "/backup.zip",
        "title": "Exposed backup archive",
        "severity": "HIGH",
        "signatures": ["PK"],
        "needs_200": True,
    },
    {
        "path": "/.htpasswd",
        "title": "Exposed .htpasswd",
        "severity": "HIGH",
        "signatures": [":$apr1$", ":$2y$", ":{SHA}"],
        "needs_200": True,
    },
]

# Directory-listing markers (used in both detect and active stages).
DIR_LISTING_MARKERS: List[str] = [
    "Index of /",
    "<title>Directory listing for",
    "Parent Directory</a>",
]
