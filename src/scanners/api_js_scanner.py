import re
from urllib.parse import urljoin, urlparse
import requests


class ApiJsScanner:
    """Passive scanner for cookies, JavaScript endpoints/secrets, and exposed API/config paths."""

    ENDPOINT_PATTERN = re.compile(
        r"""["']((?:/api/|/v[1-9]/|/graphql|/auth/|/oauth/|/admin/)[^"'\s<>]{1,120})["']""",
        re.IGNORECASE,
    )

    SECRET_PATTERNS = {
        "AWS Access Key": re.compile(r"AKIA[0-9A-Z]{16}"),
        "Google API Key": re.compile(r"AIza[0-9A-Za-z\-_]{35}"),
        "JWT Token": re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
        "Generic Hardcoded Secret": re.compile(
            r"""(?i)(?:api[_-]?key|secret[_-]?key|access[_-]?token|client[_-]?secret)\s*[:=]\s*["']([A-Za-z0-9_\-]{16,64})["']"""
        ),
    }

    # (path, expected_content_signatures, severity)
    SENSITIVE_PATHS = [
        ("robots.txt", ["user-agent", "disallow", "allow"], "Info"),
        (".well-known/security.txt", ["contact:"], "Info"),
        ("openapi.json", ['"openapi"', '"paths"'], "Low"),
        ("swagger.json", ['"swagger"', '"paths"'], "Low"),
        ("v2/api-docs", ['"swagger"', '"paths"'], "Low"),
        ("v3/api-docs", ['"openapi"', '"paths"'], "Low"),
        (".env", ["=", "db_", "app_", "key", "secret"], "Critical"),
        (".git/config", ["[core]", "[remote"], "High"),
    ]

    def __init__(self, target_url: str, timeout: int = 10, max_js_files: int = 10):
        self.target_url = target_url.strip()
        if not self.target_url.startswith(("http://", "https://")):
            self.target_url = f"https://{self.target_url}"
        self.base_domain = urlparse(self.target_url).hostname
        self.timeout = timeout
        self.max_js_files = max_js_files
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": "AegisAudit/0.2 (API & JS Scanner)"})

    @staticmethod
    def _mask_secret(value: str) -> str:
        if len(value) <= 10:
            return value[:2] + "***"
        return f"{value[:6]}...{value[-4:]}"

    def check_cookies(self, response: requests.Response) -> list:
        findings = []
        for cookie in response.cookies:
            extra_attrs = {k.lower(): v for k, v in getattr(cookie, "_rest", {}).items()}
            has_httponly = "httponly" in extra_attrs
            samesite = extra_attrs.get("samesite")

            missing_flags = []
            if not cookie.secure:
                missing_flags.append("Secure")
            if not has_httponly:
                missing_flags.append("HttpOnly")
            if not samesite:
                missing_flags.append("SameSite")

            findings.append(
                {
                    "name": cookie.name,
                    "secure": bool(cookie.secure),
                    "httponly": has_httponly,
                    "samesite": samesite or "Not Set",
                    "missing_flags": missing_flags,
                }
            )
        return findings

    def _extract_js_urls(self, html: str, base_url: str) -> list:
        matches = re.findall(r"""<script[^>]+src=["']([^"']+)["']""", html, re.IGNORECASE)
        js_urls = []
        seen = set()

        for src in matches:
            full_url = urljoin(base_url, src)
            parsed = urlparse(full_url)
            if parsed.scheme in ("http", "https") and full_url not in seen:
                # Prioritize same-domain or subdomain scripts to avoid scanning public CDNs
                if parsed.hostname and (
                    parsed.hostname == self.base_domain
                    or parsed.hostname.endswith(f".{self.base_domain}")
                ):
                    seen.add(full_url)
                    js_urls.append(full_url)
            if len(js_urls) >= self.max_js_files:
                break

        return js_urls

    def analyze_js_files(self, html: str, base_url: str) -> dict:
        js_urls = self._extract_js_urls(html, base_url)
        discovered_endpoints = set()
        potential_secrets = []

        for js_url in js_urls:
            try:
                resp = self.session.get(js_url, timeout=self.timeout)
                # Skip non-200 or unusually large bundles (> 2 MB)
                if resp.status_code != 200 or len(resp.content) > 2_000_000:
                    continue
                content = resp.text

                for endpoint in self.ENDPOINT_PATTERN.findall(content):
                    discovered_endpoints.add(endpoint)

                for secret_type, pattern in self.SECRET_PATTERNS.items():
                    for match in pattern.findall(content):
                        raw_val = match if isinstance(match, str) else match[0]
                        potential_secrets.append(
                            {
                                "type": secret_type,
                                "source": js_url,
                                "sample": self._mask_secret(raw_val),
                            }
                        )
            except requests.RequestException:
                continue

        return {
            "js_files_scanned": js_urls,
            "endpoints_found": sorted(discovered_endpoints),
            "potential_secrets": potential_secrets,
        }

    def check_exposed_paths(self, base_url: str) -> list:
        exposed = []
        root_url = f"{urlparse(base_url).scheme}://{urlparse(base_url).netloc}/"

        for path, signatures, severity in self.SENSITIVE_PATHS:
            url = urljoin(root_url, path)
            try:
                resp = self.session.get(url, timeout=self.timeout, allow_redirects=False)
                if resp.status_code != 200:
                    continue

                body_sample = resp.text[:3000].lower()
                # Soft-404 protection: ignore HTML pages when expecting config/JSON/text files
                if "<html" in body_sample or "<!doctype html" in body_sample:
                    continue

                if any(sig in body_sample for sig in signatures):
                    exposed.append(
                        {
                            "path": f"/{path}",
                            "url": url,
                            "status_code": resp.status_code,
                            "severity": severity,
                        }
                    )
            except requests.RequestException:
                continue

        return exposed

    def run(self) -> dict:
        try:
            response = self.session.get(
                self.target_url,
                timeout=self.timeout,
                allow_redirects=True,
            )
            return {
                "cookies": self.check_cookies(response),
                "js_analysis": self.analyze_js_files(response.text, response.url),
                "exposed_paths": self.check_exposed_paths(response.url),
            }
        except requests.RequestException as exc:
            return {"error": f"API/JS scan failed: {exc}"}