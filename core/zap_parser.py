from __future__ import annotations

import hashlib
import json
import re
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlparse

from core.schemas import NormalizedFinding, Severity  #[cite: 5, 7]


class _ZapTraditionalHtmlParser(HTMLParser):
    """Parses OWASP ZAP 2.17+ Traditional HTML reports into alert records."""  #[cite: 7, 8]

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.in_alerts_section = False
        self.section_depth = 0

        self.in_h3 = False
        self._h3_buf: list[str] = []
        self.current_risk = "Medium"

        self.in_alert_title = False
        self._title_buf: list[str] = []
        self.current_alert_title = ""

        self.in_method_url = False
        self._url_buf: list[str] = []
        self.current_method_url = ""

        self.in_alerts_table = False
        self.table_depth = 0
        self.current_row_th = ""
        self.in_th = False
        self.in_td = False
        self._cell_buf: list[str] = []
        self.current_cwes: list[str] = []
        self.current_solution = ""
        self.current_param = ""
        self.current_evidence = ""

        self.records: list[dict[str, str | None]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = dict(attrs)
        cls = attr_map.get("class", "") or ""

        if tag == "section" and attr_map.get("id") == "alerts":
            self.in_alerts_section = True
            self.section_depth = 1
            return

        if not self.in_alerts_section:
            return

        if tag == "section":
            self.section_depth += 1
        elif tag == "h3":
            self.in_h3 = True
            self._h3_buf = []
        elif tag == "h5":
            self.in_alert_title = True
            self._title_buf = []
        elif tag == "span" and "request-method-n-url" in cls:
            self.in_method_url = True
            self._url_buf = []
        elif tag == "table" and "alerts-table" in cls:
            self.in_alerts_table = True
            self.table_depth = 1
            self.current_row_th = ""
            self.current_cwes = []
            self.current_solution = ""
            self.current_param = ""
            self.current_evidence = ""
        elif self.in_alerts_table:
            if tag == "table":
                self.table_depth += 1
            elif tag == "th":
                self.in_th = True
                self._cell_buf = []
            elif tag == "td":
                self.in_td = True
                self._cell_buf = []

    def handle_endtag(self, tag: str) -> None:
        if not self.in_alerts_section:
            return

        if tag == "section":
            self.section_depth -= 1
            if self.section_depth <= 0:
                self.in_alerts_section = False
            return

        if self.in_h3 and tag == "h3":
            text = " ".join("".join(self._h3_buf).split())
            match = re.search(r"\bRisk\s*=\s*(Critical|High|Medium|Low|Informational)\b", text, re.I)
            if match:
                self.current_risk = match.group(1).title()
            self.in_h3 = False
        elif self.in_alert_title and tag == "h5":
            text = " ".join("".join(self._title_buf).split())
            self.current_alert_title = re.sub(r"\s*\(\d+\)\s*$", "", text).strip()
            self.in_alert_title = False
        elif self.in_method_url and tag == "span":
            self.current_method_url = " ".join("".join(self._url_buf).split())
            self.in_method_url = False
        elif self.in_alerts_table:
            if tag == "th" and self.in_th:
                self.current_row_th = " ".join("".join(self._cell_buf).split()).lower()
                self.in_th = False
            elif tag == "td" and self.in_td:
                val = " ".join("".join(self._cell_buf).split())
                if "alert tags" in self.current_row_th:
                    self.current_cwes = [
                        m.upper().removeprefix("CWE-")
                        for m in re.findall(r"\bCWE-\d+\b", val, re.I)
                    ]
                elif "parameter" in self.current_row_th:
                    self.current_param = val
                elif "evidence" in self.current_row_th:
                    self.current_evidence = val
                elif "solution" in self.current_row_th:
                    self.current_solution = val
                self.in_td = False
            elif tag == "table":
                self.table_depth -= 1
                if self.table_depth <= 0:
                    self.in_alerts_table = False
                    parts = self.current_method_url.split(" ", 1)
                    uri = parts[1].strip() if len(parts) == 2 else self.current_method_url
                    cwe = self.current_cwes[0] if self.current_cwes else None
                    self.records.append(
                        {
                            "title": self.current_alert_title or "ZAP HTML Alert",
                            "risk": self.current_risk,
                            "uri": uri,
                            "cwe": cwe,
                            "param": self.current_param,
                            "evidence": self.current_evidence,
                            "solution": self.current_solution,
                        }
                    )

    def handle_data(self, data: str) -> None:
        if self.in_h3:
            self._h3_buf.append(data)
        if self.in_alert_title:
            self._title_buf.append(data)
        if self.in_method_url:
            self._url_buf.append(data)
        if self.in_th or self.in_td:
            self._cell_buf.append(data)


def _normalize_uri(uri: str) -> str:
    parsed = urlparse((uri or "").strip())
    if parsed.scheme and parsed.netloc:
        path = parsed.path.rstrip("/") or "/"
        return f"{parsed.scheme}://{parsed.netloc}{path}".lower()
    return (uri or "").strip().lower()


def _finding_key(name: str, cwe_id: str | None, uri: str) -> str:
    raw = f"{name.strip().lower()}|{cwe_id or ''}|{_normalize_uri(uri)}"
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:10]


def _map_risk(riskdesc: str) -> Severity:
    lower = (riskdesc or "").lower()
    if "critical" in lower:
        return "Critical"
    if "high" in lower:
        return "High"
    if "medium" in lower:
        return "Medium"
    if "low" in lower:
        return "Low"
    return "Informational"


def _parse_zap_html(raw: str, source_name: str) -> dict[str, NormalizedFinding]:
    parser = _ZapTraditionalHtmlParser()
    parser.feed(raw)
    parser.close()

    results: dict[str, NormalizedFinding] = {}
    for rec in parser.records:
        title = str(rec["title"] or "ZAP HTML Alert")
        cwe = rec["cwe"]
        uri = str(rec["uri"] or source_name)
        key = _finding_key(title, cwe, uri)

        ev_parts: list[str] = []
        if rec["param"]:
            ev_parts.append(f"Param: {rec['param']}")
        if rec["evidence"]:
            ev_parts.append(f"Evidence: {str(rec['evidence'])[:120]}")
        if rec["solution"]:
            ev_parts.append(f"Fix: {str(rec['solution'])[:140]}")

        results[key] = NormalizedFinding(
            finding_id=f"ZAP-{key}",
            source="zap",
            title=title[:160],
            endpoint_or_component=_normalize_uri(uri),
            cwe_id=cwe,
            severity=_map_risk(str(rec["risk"] or "Medium")),
            status="new",
            evidence=" | ".join(ev_parts) or f"HTML report: {source_name}",
        )
    return results


def parse_zap_report(path: str | Path) -> dict[str, NormalizedFinding]:
    """Parse an OWASP ZAP JSON or Traditional HTML report into a fingerprint-keyed dict."""  #[cite: 7, 8]
    p = Path(path)
    raw = p.read_text(encoding="utf-8-sig", errors="replace")
    stripped = raw.lstrip()

    if not stripped:
        raise ValueError(f"ZAP report is empty: {p}")

    if p.suffix.lower() in (".html", ".htm") or stripped.startswith(("<!DOCTYPE", "<html", "<HTML")):
        return _parse_zap_html(raw, p.name)

    try:
        data = json.loads(stripped)
    except json.JSONDecodeError as exc:
        preview = stripped[:120].replace("\n", " ")
        raise ValueError(f"Invalid ZAP JSON in '{p.name}' ({exc}). Starts with: {preview!r}") from exc

    results: dict[str, NormalizedFinding] = {}
    sites = data.get("site", []) if isinstance(data, dict) else []
    for site in sites:
        if not isinstance(site, dict):
            continue
        site_name = str(site.get("@name", "") or "")
        for alert in site.get("alerts", []):
            if not isinstance(alert, dict):
                continue
            name = str(alert.get("name", "Unnamed Alert"))
            cwe = str(alert.get("cweid", "") or "").strip() or None
            severity = _map_risk(str(alert.get("riskdesc", "")))
            solution = re.sub(r"<[^>]+>", " ", str(alert.get("solution", ""))).strip()
            instances = alert.get("instances", []) or [{"uri": site_name}]

            for inst in instances:
                if not isinstance(inst, dict):
                    continue
                uri = str(inst.get("uri", site_name) or "")
                key = _finding_key(name, cwe, uri)
                param = str(inst.get("param", "N/A") or "N/A")
                results[key] = NormalizedFinding(
                    finding_id=f"ZAP-{key}",
                    source="zap",
                    title=name[:160],
                    endpoint_or_component=_normalize_uri(uri),
                    cwe_id=cwe,
                    severity=severity,
                    status="new",
                    evidence=f"Param: {param} | Fix: {solution[:220]}",
                )
    return results


# Backwards-compatible alias
parse_zap_json = parse_zap_report  #[cite: 7]


def diff_zap_scans(
    baseline_path: str | Path,
    rescan_path: str | Path | None,
) -> list[NormalizedFinding]:
    """Identify resolved, persistent, and newly reported findings across two scans."""  #[cite: 7]
    baseline = parse_zap_report(baseline_path)
    if not rescan_path:
        return [f.model_copy(update={"status": "new"}) for f in baseline.values()]

    rescan = parse_zap_report(rescan_path)
    merged: list[NormalizedFinding] = []

    for key, finding in baseline.items():
        if key in rescan:
            merged.append(rescan[key].model_copy(update={"status": "persistent"}))
        else:
            merged.append(finding.model_copy(update={"status": "resolved"}))

    for key, finding in rescan.items():
        if key not in baseline:
            merged.append(finding.model_copy(update={"status": "new"}))

    return merged
