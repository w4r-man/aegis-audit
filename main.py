import argparse
import json
import os
import re
from datetime import datetime, timezone
from rich.console import Console
from rich.table import Table
from src.scanners.web_scanner import WebScanner

console = Console()


def save_report(data: dict) -> str:
    os.makedirs("reports", exist_ok=True)
    safe_host = re.sub(r"[^a-zA-Z0-9.-]", "_", data.get("hostname") or "target")
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    filepath = os.path.join("reports", f"{safe_host}_{timestamp}.json")

    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)

    return filepath


def display_summary(data: dict) -> None:
    if not data.get("reachable"):
        console.print(f"[bold red]Scan Failed:[/bold red] {data.get('error')}")
        return

    table = Table(title=f"Aegis Audit - Core Scan Summary ({data['hostname']})")
    table.add_column("Check", style="cyan", no_wrap=True)
    table.add_column("Status / Result", style="white")

    table.add_row("Final URL", f"{data['final_url']} (HTTP {data['status_code']})")

    # Security headers summary
    headers_audit = data["headers_audit"]
    missing_names = [item["header"] for item in headers_audit["missing"]]
    table.add_row(
        "Missing Security Headers",
        ", ".join(missing_names) if missing_names else "[green]None (All core headers present)[/green]",
    )

    # Info disclosure
    disclosed = headers_audit["info_disclosure"]
    disclosed_text = ", ".join(f"{k}: {v}" for k, v in disclosed.items()) if disclosed else "None"
    table.add_row("Info Disclosure", disclosed_text)

    # SSL/TLS summary
    ssl_info = data["ssl_tls"]
    if ssl_info.get("enabled"):
        ssl_text = (
            f"{ssl_info['tls_version']} | Issuer: {ssl_info['issuer']} | "
            f"Days left: {ssl_info['days_remaining']}"
        )
    else:
        ssl_text = f"[red]{ssl_info.get('issue') or ssl_info.get('error')}[/red]"
    table.add_row("SSL / TLS", ssl_text)

    # CORS summary
    cors_info = data["cors"]
    cors_text = f"[{cors_info.get('severity', 'Unknown')}] {cors_info.get('status', cors_info.get('error'))}"
    table.add_row("CORS Policy", cors_text)

    console.print(table)


def main():
    parser = argparse.ArgumentParser(
        description="Aegis Audit - Modular Web & API Security Auditor"
    )
    parser.add_argument("url", help="Target URL or domain (e.g., https://example.com)")
    args = parser.parse_args()

    console.print(f"[bold blue][*][/bold blue] Starting core passive scan on: {args.url}")
    scanner = WebScanner(args.url)
    results = scanner.run()

    display_summary(results)
    report_path = save_report(results)
    console.print(f"[bold green][+][/bold green] JSON report saved to: {report_path}")


if __name__ == "__main__":
    main()