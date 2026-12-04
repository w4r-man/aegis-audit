import argparse
import json
import os
import re
from datetime import datetime, timezone
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from src.scanners.web_scanner import WebScanner
from src.scanners.api_js_scanner import ApiJsScanner
from src.ai.analyzer import SecurityAnalyzer
from src.reporting.report_generator import ReportGenerator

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

    table = Table(title=f"Aegis Audit - Technical Scan Summary ({data['hostname']})")
    table.add_column("Check", style="cyan", no_wrap=True)
    table.add_column("Status / Result", style="white")

    table.add_row("Final URL", f"{data['final_url']} (HTTP {data['status_code']})")

    headers_audit = data["headers_audit"]
    missing_names = [item["header"] for item in headers_audit["missing"]]
    table.add_row(
        "Missing Security Headers",
        ", ".join(missing_names) if missing_names else "[green]None (All core headers present)[/green]",
    )

    disclosed = headers_audit["info_disclosure"]
    disclosed_text = ", ".join(f"{k}: {v}" for k, v in disclosed.items()) if disclosed else "None"
    table.add_row("Info Disclosure", disclosed_text)

    ssl_info = data["ssl_tls"]
    if ssl_info.get("enabled"):
        ssl_text = (
            f"{ssl_info['tls_version']} | Issuer: {ssl_info['issuer']} | "
            f"Days left: {ssl_info['days_remaining']}"
        )
    else:
        ssl_text = f"[red]{ssl_info.get('issue') or ssl_info.get('error')}[/red]"
    table.add_row("SSL / TLS", ssl_text)

    cors_info = data["cors"]
    cors_text = f"[{cors_info.get('severity', 'Unknown')}] {cors_info.get('status', cors_info.get('error'))}"
    table.add_row("CORS Policy", cors_text)

    api_js = data.get("api_js_audit", {})
    if "error" in api_js:
        table.add_row("API & JS Audit", f"[red]{api_js['error']}[/red]")
    elif api_js:
        cookies = api_js.get("cookies", [])
        weak_cookies = [c["name"] for c in cookies if c["missing_flags"]]
        table.add_row(
            "Cookies",
            f"{len(cookies)} total | Weak: {', '.join(weak_cookies) if weak_cookies else 'None'}",
        )

        js_info = api_js.get("js_analysis", {})
        table.add_row(
            "JavaScript Recon",
            f"Files: {len(js_info.get('js_files_scanned', []))} | "
            f"Endpoints: {len(js_info.get('endpoints_found', []))} | "
            f"Potential Secrets: {len(js_info.get('potential_secrets', []))}",
        )

        exposed = api_js.get("exposed_paths", [])
        exposed_text = (
            ", ".join(f"{item['path']} ({item['severity']})" for item in exposed)
            if exposed
            else "None"
        )
        table.add_row("Exposed Paths", exposed_text)

    console.print(table)


def display_ai_analysis(ai_result: dict) -> None:
    if not ai_result:
        return

    if ai_result.get("status") != "success":
        console.print(
            f"[bold yellow][!] AI Analysis {ai_result.get('status', 'unavailable')}:[/bold yellow] "
            f"{ai_result.get('error')}"
        )
        for err in ai_result.get("details", []):
            console.print(f"  [dim]- {err}[/dim]")
        return

    analysis = ai_result.get("analysis", {})
    risk = analysis.get("overall_risk", "Unknown")
    score = analysis.get("risk_score", "N/A")
    model_used = ai_result.get("model_used", "OpenRouter")

    risk_color = {
        "Critical": "bold red",
        "High": "red",
        "Medium": "yellow",
        "Low": "cyan",
        "Info": "green",
    }.get(risk, "white")

    summary_text = (
        f"[bold]Overall Risk:[/bold] [{risk_color}]{risk} ({score}/100)[/{risk_color}]   "
        f"[dim](Model: {model_used})[/dim]\n\n"
        f"{analysis.get('executive_summary', '')}"
    )
    console.print(Panel(summary_text, title="AI Security Assessment", border_style="magenta"))

    findings = analysis.get("findings", [])
    if findings:
        f_table = Table(title="Prioritized Findings & Remediation", show_lines=True)
        f_table.add_column("Severity", style="bold", width=10)
        f_table.add_column("Finding & OWASP", style="cyan", width=28)
        f_table.add_column("Impact & Recommended Fix", style="white")

        for item in findings:
            sev = item.get("severity", "Info")
            sev_style = {
                "Critical": "bold red",
                "High": "red",
                "Medium": "yellow",
                "Low": "cyan",
                "Info": "green",
            }.get(sev, "white")

            title_block = f"{item.get('title', 'Finding')}\n[dim]{item.get('owasp_category', '')}[/dim]"
            detail_block = (
                f"[bold]Impact:[/bold] {item.get('impact', '')}\n"
                f"[bold green]Fix:[/bold green] {item.get('remediation', '')}"
            )
            f_table.add_row(f"[{sev_style}]{sev}[/{sev_style}]", title_block, detail_block)

        console.print(f_table)

    actions = analysis.get("priority_actions", [])
    if actions:
        console.print("[bold magenta]Top Priority Actions:[/bold magenta]")
        for idx, action in enumerate(actions, 1):
            console.print(f"  {idx}. {action}")


def export_visual_reports(results: dict, json_path: str, export_pdf: bool) -> dict:
    reporter = ReportGenerator()
    generated = reporter.generate_reports(results, json_path, export_pdf=export_pdf)
    console.print(f"[bold green][+][/bold green] HTML report saved to: {generated['html']}")

    pdf_info = generated.get("pdf")
    if pdf_info:
        if pdf_info["status"] == "success":
            console.print(f"[bold green][+][/bold green] PDF report saved to: {pdf_info['path']}")
        else:
            console.print(f"[bold yellow][!] PDF export {pdf_info['status']}:[/bold yellow] {pdf_info['error']}")
    return generated


def process_target(url: str, no_ai: bool, no_html: bool, export_pdf: bool) -> dict:
    console.print(f"\n[bold blue][*][/bold blue] Starting core passive scan on: {url}")
    web_scanner = WebScanner(url)
    results = web_scanner.run()

    if results.get("reachable"):
        console.print("[bold blue][*][/bold blue] Running API, JavaScript & exposed paths audit...")
        api_js_scanner = ApiJsScanner(results["final_url"])
        results["api_js_audit"] = api_js_scanner.run()

    display_summary(results)

    if results.get("reachable") and not no_ai:
        console.print("[bold magenta][*][/bold magenta] Running AI security triage via OpenRouter...")
        analyzer = SecurityAnalyzer()
        results["ai_analysis"] = analyzer.analyze(results)
        display_ai_analysis(results["ai_analysis"])

    report_path = save_report(results)
    console.print(f"[bold green][+][/bold green] Full JSON report saved to: {report_path}")

    html_path = None
    if not no_html and results.get("reachable"):
        generated = export_visual_reports(results, report_path, export_pdf)
        html_path = generated.get("html")

    ai_block = results.get("ai_analysis", {})
    risk = "N/A"
    if isinstance(ai_block, dict) and ai_block.get("status") == "success":
        analysis = ai_block.get("analysis", {})
        risk = f"{analysis.get('overall_risk', 'N/A')} ({analysis.get('risk_score', 'N/A')}/100)"
    elif results.get("reachable"):
        risk = f"CORS: {results.get('cors', {}).get('severity', 'Info')}"

    return {
        "target": results.get("hostname") or url,
        "status": f"HTTP {results['status_code']}" if results.get("reachable") else "Unreachable",
        "risk": risk,
        "report": html_path or report_path,
    }


def load_targets_file(filepath: str) -> list:
    if not os.path.isfile(filepath):
        raise FileNotFoundError(f"Targets file not found: {filepath}")
    targets = []
    with open(filepath, "r", encoding="utf-8") as f:
        for line in f:
            cleaned = line.strip()
            if cleaned and not cleaned.startswith("#"):
                targets.append(cleaned)
    return targets


def main():
    parser = argparse.ArgumentParser(
        description="Aegis Audit - Modular Web & API Security Auditor with AI Triage & Reporting"
    )
    parser.add_argument("url", nargs="?", help="Target URL or domain (e.g., https://example.com)")
    parser.add_argument(
        "-t", "--targets",
        help="Path to a text file containing one target URL/domain per line for batch scanning",
    )
    parser.add_argument(
        "-a", "--analyze-file",
        help="Run AI analysis on an existing JSON report without re-scanning",
    )
    parser.add_argument(
        "-r", "--report-only",
        help="Generate HTML/PDF report directly from an existing JSON file",
    )
    parser.add_argument("--no-ai", action="store_true", help="Skip AI analysis")
    parser.add_argument("--no-html", action="store_true", help="Skip HTML report generation")
    parser.add_argument("-p", "--pdf", action="store_true", help="Export a PDF copy alongside HTML")
    args = parser.parse_args()

    if not any([args.url, args.targets, args.analyze_file, args.report_only]):
        parser.error("Provide a target URL, --targets, --analyze-file, or --report-only")

    if args.targets:
        targets = load_targets_file(args.targets)
        if not targets:
            console.print("[bold yellow][!] No valid targets found in file.[/bold yellow]")
            return

        console.print(f"[bold cyan][*][/bold cyan] Batch mode: loaded {len(targets)} target(s).")
        batch_rows = []
        for idx, target_url in enumerate(targets, 1):
            console.rule(f"[bold cyan]Target {idx}/{len(targets)}: {target_url}[/bold cyan]")
            batch_rows.append(process_target(target_url, args.no_ai, args.no_html, args.pdf))

        summary_table = Table(title="Aegis Audit - Batch Execution Summary")
        summary_table.add_column("Host", style="cyan")
        summary_table.add_column("HTTP Status", style="white")
        summary_table.add_column("Risk Assessment", style="magenta")
        summary_table.add_column("Primary Report", style="green")
        for row in batch_rows:
            summary_table.add_row(row["target"], row["status"], row["risk"], row["report"])
        console.print("\n", summary_table)
        return

    if args.report_only:
        console.print(f"[bold blue][*][/bold blue] Generating visual report from: {args.report_only}")
        with open(args.report_only, "r", encoding="utf-8") as f:
            results = json.load(f)
        if not args.no_html and results.get("reachable"):
            export_visual_reports(results, args.report_only, args.pdf)
        return

    if args.analyze_file:
        console.print(f"[bold blue][*][/bold blue] Loading existing report: {args.analyze_file}")
        with open(args.analyze_file, "r", encoding="utf-8") as f:
            results = json.load(f)
        display_summary(results)
        if results.get("reachable") and not args.no_ai:
            console.print("[bold magenta][*][/bold magenta] Running AI security triage via OpenRouter...")
            analyzer = SecurityAnalyzer()
            results["ai_analysis"] = analyzer.analyze(results)
            display_ai_analysis(results["ai_analysis"])
        report_path = save_report(results)
        console.print(f"[bold green][+][/bold green] Full JSON report saved to: {report_path}")
        if not args.no_html and results.get("reachable"):
            export_visual_reports(results, report_path, args.pdf)
        return

    process_target(args.url, args.no_ai, args.no_html, args.pdf)


if __name__ == "__main__":
    main()