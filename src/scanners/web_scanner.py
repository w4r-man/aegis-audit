import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse
import requests


class WebScanner:
    """Core passive web security scanner for headers, SSL/TLS, and CORS."""

    SECURITY_HEADERS = {
        "Strict-Transport-Security": "Enforces HTTPS connections (HSTS)",
        "Content-Security-Policy": "Mitigates XSS and data injection attacks (CSP)",
        "X-Frame-Options": "Prevents clickjacking via iframe embedding",
        "X-Content-Type-Options": "Prevents MIME-type sniffing",
        "Referrer-Policy": "Controls referrer information leakage",
        "Permissions-Policy": "Restricts browser features like camera and geolocation",
    }

    INFO_HEADERS = ["Server", "X-Powered-By", "X-AspNet-Version", "X-Generator"]

    def __init__(self, target_url: str, timeout: int = 10):
        self.target_url = self._normalize_url(target_url)
        self.parsed = urlparse(self.target_url)
        self.hostname = self.parsed.hostname
        self.port = self.parsed.port or (443 if self.parsed.scheme == "https" else 80)
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": "AegisAudit/0.1 (Security Scanner)"})

    @staticmethod
    def _normalize_url(url: str) -> str:
        url = url.strip()
        if not url.startswith(("http://", "https://")):
            return f"https://{url}"
        return url

    def check_security_headers(self, headers: requests.structures.CaseInsensitiveDict) -> dict:
        present = {}
        missing = []

        for header, purpose in self.SECURITY_HEADERS.items():
            if header in headers:
                present[header] = headers[header]
            else:
                missing.append({"header": header, "purpose": purpose})

        disclosed = {
            header: headers[header]
            for header in self.INFO_HEADERS
            if header in headers
        }

        return {
            "present": present,
            "missing": missing,
            "info_disclosure": disclosed,
        }

    def check_ssl_tls(self) -> dict:
        if self.parsed.scheme != "https":
            return {
                "enabled": False,
                "issue": "Target is using plain HTTP instead of HTTPS",
            }

        context = ssl.create_default_context()
        try:
            with socket.create_connection((self.hostname, self.port), timeout=self.timeout) as sock:
                with context.wrap_socket(sock, server_hostname=self.hostname) as ssock:
                    cert = ssock.getpeercert()
                    tls_version = ssock.version()

            issuer = {}
            for rdn in cert.get("issuer", ()):
                for key, value in rdn:
                    issuer[key] = value

            not_after_str = cert.get("notAfter")
            days_left = None
            if not_after_str:
                expires_at = datetime.strptime(
                    not_after_str, "%b %d %H:%M:%S %Y %Z"
                ).replace(tzinfo=timezone.utc)
                days_left = (expires_at - datetime.now(timezone.utc)).days

            return {
                "enabled": True,
                "tls_version": tls_version,
                "issuer": issuer.get("organizationName", issuer.get("commonName", "Unknown")),
                "expires_on": not_after_str,
                "days_remaining": days_left,
                "is_expired": days_left is not None and days_left < 0,
            }
        except Exception as exc:
            return {
                "enabled": False,
                "error": str(exc),
            }

    def check_cors(self) -> dict:
        test_origin = "https://evil-aegis-test.com"
        try:
            resp = self.session.get(
                self.target_url,
                headers={"Origin": test_origin},
                timeout=self.timeout,
                allow_redirects=True,
            )
            acao = resp.headers.get("Access-Control-Allow-Origin")
            acac = resp.headers.get("Access-Control-Allow-Credentials", "").lower() == "true"

            severity = "None"
            status = "No obvious CORS misconfiguration detected"

            if acao == test_origin and acac:
                severity = "High"
                status = "Reflects arbitrary Origin with Allow-Credentials enabled"
            elif acao == test_origin:
                severity = "Medium"
                status = "Reflects arbitrary Origin in Access-Control-Allow-Origin"
            elif acao == "*" and acac:
                severity = "High"
                status = "Wildcard Origin combined with Allow-Credentials"
            elif acao == "*":
                severity = "Info"
                status = "Wildcard (*) CORS policy enabled (publicly readable)"

            return {
                "allow_origin": acao,
                "allow_credentials": acac,
                "severity": severity,
                "status": status,
            }
        except requests.RequestException as exc:
            return {"error": str(exc)}

    def run(self) -> dict:
        result = {
            "target": self.target_url,
            "hostname": self.hostname,
            "scanned_at": datetime.now(timezone.utc).isoformat(),
            "reachable": False,
        }

        try:
            response = self.session.get(
                self.target_url,
                timeout=self.timeout,
                allow_redirects=True,
            )
            result["reachable"] = True
            result["status_code"] = response.status_code
            result["final_url"] = response.url
            result["headers_audit"] = self.check_security_headers(response.headers)
            result["ssl_tls"] = self.check_ssl_tls()
            result["cors"] = self.check_cors()
        except requests.RequestException as exc:
            result["error"] = f"Connection failed: {exc}"

        return result