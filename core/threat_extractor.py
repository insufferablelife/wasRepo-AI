from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from core.schemas import NormalizedFinding, Severity

STRIDE_MAP = {
    "s": "Spoofing",
    "spoofing": "Spoofing",
    "t": "Tampering",
    "tampering": "Tampering",
    "r": "Repudiation",
    "repudiation": "Repudiation",
    "i": "Information Disclosure",
    "information disclosure": "Information Disclosure",
    "info disclosure": "Information Disclosure",
    "d": "Denial of Service",
    "dos": "Denial of Service",
    "denial of service": "Denial of Service",
    "e": "Elevation of Privilege",
    "eop": "Elevation of Privilege",
    "elevation of privilege": "Elevation of Privilege",
}

SEVERITY_VALUES: set[str] = {"Critical", "High", "Medium", "Low", "Informational"}


def _short_id(prefix: str, *parts: str) -> str:
    raw = "|".join(p.strip().lower() for p in parts if p)
    digest = hashlib.sha1(raw.encode("utf-8")).hexdigest()[:8]
    return f"{prefix}-{digest}"


def normalize_stride(raw: str | None) -> str | None:
    if not raw:
        return None
    cleaned = re.sub(r"[^a-zA-Z\s]", "", raw).strip().lower()
    return STRIDE_MAP.get(cleaned, raw.strip())


def normalize_severity(raw: str | None, default: Severity = "Medium") -> Severity:
    if not raw:
        return default
    lower = raw.strip().lower()
    for val in SEVERITY_VALUES:
        if val.lower() in lower:
            return val  # type: ignore[return-value]
    if "crit" in lower:
        return "Critical"
    if "med" in lower:
        return "Medium"
    if "info" in lower:
        return "Informational"
    return default


def _read_text(path: str | Path) -> str:
    return Path(path).read_text(encoding="utf-8", errors="replace")


def _extract_cwe(text: str) -> str | None:
    match = re.search(r"\bCWE[-:\s]?(\d+)\b", text, re.IGNORECASE)
    return match.group(1) if match else None


def _parse_markdown_table(text: str) -> list[dict[str, str]]:
    lines = [ln.strip() for ln in text.splitlines() if ln.strip().startswith("|")]
    if len(lines) < 3:
        return []
    headers = [h.strip().lower() for h in lines[0].strip("|").split("|")]
    rows: list[dict[str, str]] = []
    for line in lines[2:]:
        cells = [c.strip() for c in line.strip("|").split("|")]
        if len(cells) == len(headers):
            rows.append(dict(zip(headers, cells)))
    return rows


def extract_threat_model_findings(source_path: str | Path) -> list[NormalizedFinding]:
    """Extract structured threat-model findings from JSON, Markdown, or text."""
    path = Path(source_path)
    raw = _read_text(path)
    findings: list[NormalizedFinding] = []

    # 1. Try JSON first
    if path.suffix.lower() == ".json" or raw.lstrip().startswith(("{", "[")):
        try:
            data = json.loads(raw)
            items: list[dict[str, Any]] = []
            if isinstance(data, list):
                items = [x for x in data if isinstance(x, dict)]
            elif isinstance(data, dict):
                for key in ("threats", "findings", "items", "threat_model"):
                    if isinstance(data.get(key), list):
                        items = [x for x in data[key] if isinstance(x, dict)]
                        break

            for idx, item in enumerate(items, 1):
                title = str(item.get("title") or item.get("name") or item.get("threat") or f"Threat {idx}").strip()
                component = str(item.get("component") or item.get("target") or item.get("asset") or "").strip()
                stride = normalize_stride(str(item.get("stride") or item.get("category") or ""))
                severity = normalize_severity(str(item.get("severity") or item.get("risk") or "Medium"))
                desc = str(item.get("description") or item.get("impact") or item.get("mitigation") or "").strip()
                cwe = str(item.get("cwe_id") or item.get("cwe") or "").strip() or _extract_cwe(f"{title} {desc}")

                findings.append(
                    NormalizedFinding(
                        finding_id=_short_id("TM", title, component, str(idx)),
                        source="threat_model",
                        title=title,
                        endpoint_or_component=component,
                        cwe_id=cwe,
                        severity=severity,
                        status="new",
                        stride_category=stride,
                        evidence=desc,
                    )
                )
            if findings:
                return findings
        except json.JSONDecodeError:
            pass

    # 2. Markdown table fallback
    table_rows = _parse_markdown_table(raw)
    if table_rows:
        for idx, row in enumerate(table_rows, 1):
            title = row.get("threat") or row.get("title") or row.get("name") or f"Threat {idx}"
            component = row.get("component") or row.get("target") or row.get("element") or ""
            stride = normalize_stride(row.get("stride") or row.get("category"))
            severity = normalize_severity(row.get("severity") or row.get("risk") or "Medium")
            desc = row.get("description") or row.get("mitigation") or row.get("notes") or ""
            findings.append(
                NormalizedFinding(
                    finding_id=_short_id("TM", title, component, str(idx)),
                    source="threat_model",
                    title=title,
                    endpoint_or_component=component,
                    cwe_id=_extract_cwe(f"{title} {desc}"),
                    severity=severity,
                    status="new",
                    stride_category=stride,
                    evidence=desc,
                )
            )
        return findings

    # 3. Line/bullet fallback for plain-text threat model exports
    for idx, line in enumerate(raw.splitlines(), 1):
        cleaned = re.sub(r"^\s*(?:[-*+]|\d+[.)])\s*", "", line).strip()
        if len(cleaned) < 12:
            continue
        stride_match = re.search(r"\b(Spoofing|Tampering|Repudiation|Information Disclosure|Denial of Service|Elevation of Privilege)\b", cleaned, re.I)
        stride = normalize_stride(stride_match.group(1) if stride_match else None)
        severity = normalize_severity(cleaned, default="Medium")
        title = cleaned.split(":")[0][:90].strip()
        findings.append(
            NormalizedFinding(
                finding_id=_short_id("TM", cleaned, str(idx)),
                source="threat_model",
                title=title,
                endpoint_or_component="",
                cwe_id=_extract_cwe(cleaned),
                severity=severity,
                status="new",
                stride_category=stride,
                evidence=cleaned,
            )
        )

    return findings


def extract_manual_validations(source_path: str | Path) -> list[dict[str, Any]]:
    """Extract manual attack validation records for matching against findings."""
    path = Path(source_path)
    raw = _read_text(path)
    records: list[dict[str, Any]] = []

    if path.suffix.lower() == ".json" or raw.lstrip().startswith(("{", "[")):
        try:
            data = json.loads(raw)
            items = data if isinstance(data, list) else data.get("validations", data.get("results", []))
            if isinstance(items, list):
                for item in items:
                    if not isinstance(item, dict):
                        continue
                    records.append(
                        {
                            "title": str(item.get("title") or item.get("test") or "Manual Validation").strip(),
                            "endpoint": str(item.get("endpoint") or item.get("uri") or item.get("target") or "").strip(),
                            "severity": normalize_severity(str(item.get("severity") or "Medium")),
                            "exploitable": item.get("exploitable") if isinstance(item.get("exploitable"), bool) else None,
                            "notes": str(item.get("notes") or item.get("evidence") or item.get("result") or "").strip(),
                        }
                    )
                return records
        except json.JSONDecodeError:
            pass

    # Plain-text / Markdown fallback (e.g., "- [EXPLOITABLE] /api/login: SQLi confirmed")
    for line in raw.splitlines():
        cleaned = re.sub(r"^\s*(?:[-*+]|\d+[.)])\s*", "", line).strip()
        if not cleaned:
            continue
        exploitable: bool | None = None
        if re.search(r"\b(confirmed|exploitable|vulnerable|bypassed)\b", cleaned, re.I):
            exploitable = True
        elif re.search(r"\b(not exploitable|mitigated|blocked|false positive)\b", cleaned, re.I):
            exploitable = False

        endpoint_match = re.search(r"(https?://\S+|/[A-Za-z0-9_./-]{2,})", cleaned)
        endpoint = endpoint_match.group(1) if endpoint_match else ""
        title = cleaned.split(":")[0][:90].strip()

        records.append(
            {
                "title": title,
                "endpoint": endpoint,
                "severity": normalize_severity(cleaned, default="Medium"),
                "exploitable": exploitable,
                "notes": cleaned,
            }
        )

    return records
