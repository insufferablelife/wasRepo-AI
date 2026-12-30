import hashlib
import json
import re
from urllib.parse import urlparse
from core.schemas import NormalizedFinding

def _normalize_uri(uri: str) -> str:
    parsed = urlparse(uri.strip())
    path = parsed.path.rstrip("/") or "/"
    return f"{parsed.scheme}://{parsed.netloc}{path}".lower()

def _finding_key(name: str, cwe_id: str | None, uri: str) -> str:
    raw = f"{name.strip().lower()}|{cwe_id or ''}|{_normalize_uri(uri)}"
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:10]

def _map_risk(riskdesc: str) -> str:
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

def parse_zap_json(path: str) -> dict[str, NormalizedFinding]:
    """Parse a ZAP JSON report into a dict keyed by deterministic fingerprint."""
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        data = json.load(fh)

    results: dict[str, NormalizedFinding] = {}
    for site in data.get("site", []):
        for alert in site.get("alerts", []):
            name = alert.get("name", "Unnamed Alert")
            cwe = str(alert.get("cweid", "") or "").strip() or None
            severity = _map_risk(alert.get("riskdesc", ""))
            solution = re.sub(r"<[^>]+>", " ", alert.get("solution", "")).strip()
            instances = alert.get("instances", []) or [{"uri": site.get("@name", "")}]

            for inst in instances:
                uri = inst.get("uri", site.get("@name", ""))
                key = _finding_key(name, cwe, uri)
                results[key] = NormalizedFinding(
                    finding_id=f"ZAP-{key}",
                    source="zap",
                    title=name,
                    endpoint_or_component=_normalize_uri(uri),
                    cwe_id=cwe,
                    severity=severity,
                    evidence=f"Param: {inst.get('param', 'N/A')} | Fix: {solution[:220]}",
                )
    return results

def diff_zap_scans(baseline_path: str, rescan_path: str | None) -> list[NormalizedFinding]:
    """Identify resolved, persistent, and newly reported findings across two scans."""
    baseline = parse_zap_json(baseline_path)
    if not rescan_path:
        return [f.model_copy(update={"status": "new"}) for f in baseline.values()]

    rescan = parse_zap_json(rescan_path)
    merged: list[NormalizedFinding] = []

    for key, f in baseline.items():
        if key in rescan:
            merged.append(rescan[key].model_copy(update={"status": "persistent"}))
        else:
            merged.append(f.model_copy(update={"status": "resolved"}))

    for key, f in rescan.items():
        if key not in baseline:
            merged.append(f.model_copy(update={"status": "new"}))

    return merged
