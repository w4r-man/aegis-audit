import os
from datetime import datetime
from typing import Any, Dict
from jinja2 import Environment, FileSystemLoader, select_autoescape


class ReportGenerator:
    """Generates executive HTML and optional PDF reports from Aegis Audit JSON results."""

    def __init__(self):
        template_dir = os.path.dirname(os.path.abspath(__file__))
        self.env = Environment(
            loader=FileSystemLoader(template_dir),
            autoescape=select_autoescape(["html", "xml"]),
        )
        self.template = self.env.get_template("template.html")

    @staticmethod
    def _format_date(iso_str: str) -> str:
        if not iso_str:
            return "N/A"
        try:
            dt = datetime.fromisoformat(iso_str)
            return dt.strftime("%Y-%m-%d %H:%M UTC")
        except ValueError:
            return iso_str

    def _build_context(self, scan_data: Dict[str, Any]) -> Dict[str, Any]:
        headers_audit = scan_data.get("headers_audit", {})
        api_js = scan_data.get("api_js_audit", {})
        if not isinstance(api_js, dict):
            api_js = {}

        ai_block = scan_data.get("ai_analysis", {})
        ai_ok = isinstance(ai_block, dict) and ai_block.get("status") == "success"
        analysis = ai_block.get("analysis", {}) if ai_ok else {}

        # Derive fallback risk badge if AI was skipped or unavailable
        cors_sev = scan_data.get("cors", {}).get("severity", "Info")
        default_risk = cors_sev if cors_sev in ("Critical", "High", "Medium") else "Info"

        return {
            "data": scan_data,
            "formatted_date": self._format_date(scan_data.get("scanned_at", "")),
            "overall_risk": analysis.get("overall_risk", default_risk),
            "risk_score": analysis.get("risk_score", "N/A"),
            "executive_summary": analysis.get("executive_summary", ""),
            "findings": analysis.get("findings", []),
            "priority_actions": analysis.get("priority_actions", []),
            "model_used": ai_block.get("model_used", "") if ai_ok else "",
            "ssl_tls": scan_data.get("ssl_tls", {}),
            "cors": scan_data.get("cors", {}),
            "missing_headers": headers_audit.get("missing", []),
            "present_headers": headers_audit.get("present", {}),
            "info_disclosure": headers_audit.get("info_disclosure", {}),
            "cookies": api_js.get("cookies", []),
            "js_analysis": api_js.get("js_analysis", {}),
            "exposed_paths": api_js.get("exposed_paths", []),
        }

    def generate_html(self, scan_data: Dict[str, Any], output_path: str) -> str:
        context = self._build_context(scan_data)
        rendered_html = self.template.render(**context)
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(rendered_html)
        return output_path

    @staticmethod
    def generate_pdf(html_path: str, pdf_path: str) -> Dict[str, Any]:
        try:
            from weasyprint import HTML

            HTML(filename=html_path).write_pdf(pdf_path)
            return {"status": "success", "path": pdf_path}
        except ImportError:
            return {
                "status": "skipped",
                "error": "WeasyPrint is not installed. Open the HTML file in your browser and press Ctrl+P -> Save as PDF.",
            }
        except OSError as exc:
            return {
                "status": "failed",
                "error": f"WeasyPrint system libraries missing ({exc}). You can print the HTML report to PDF from Firefox/Chrome.",
            }
        except Exception as exc:
            return {"status": "failed", "error": str(exc)}

    def generate_reports(
        self, scan_data: Dict[str, Any], json_report_path: str, export_pdf: bool = False
    ) -> Dict[str, Any]:
        base_path = os.path.splitext(json_report_path)[0]
        html_path = f"{base_path}.html"
        self.generate_html(scan_data, html_path)

        output = {"html": html_path, "pdf": None}

        if export_pdf:
            pdf_path = f"{base_path}.pdf"
            output["pdf"] = self.generate_pdf(html_path, pdf_path)

        return output