import json
from core.schemas import AssessmentBundle, NormalizedFinding
from core.zap_parser import diff_zap_scans

def load_structured_file(path: str) -> dict | list | str:
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        raw = fh.read()
    if path.lower().endswith(".json"):
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            pass
    return raw

def associate_manual_validations(
    findings: list[NormalizedFinding],
    validations: list[dict],
) -> list[NormalizedFinding]:
    """Join manual attack validation notes onto matching ZAP/threat findings."""
    for v in validations:
        target = (v.get("endpoint") or v.get("title") or "").lower()
        matched = False
        for f in findings:
            if target and (target in f.endpoint_or_component.lower() or target in f.title.lower()):
                f.manual_validation_note = v.get("notes", "")
                f.manual_exploitable = v.get("exploitable")
                matched = True
        if not matched:
            findings.append(NormalizedFinding(
                finding_id=f"MAN-{len(findings)+1}",
                source="manual_validation",
                title=v.get("title", "Manual Finding"),
                endpoint_or_component=v.get("endpoint", ""),
                severity=v.get("severity", "Medium"),
                status="manual_only",
                manual_validation_note=v.get("notes", ""),
                manual_exploitable=v.get("exploitable"),
            ))
    return findings

def build_assessment_bundle(
    arch_description: str,
    trust_boundaries: str,
    mitigations_summary: str,
    audience: str,
    baseline_zap_path: str | None,
    rescan_zap_path: str | None,
    threat_model_path: str | None,
    manual_val_path: str | None,
) -> AssessmentBundle:
    findings: list[NormalizedFinding] = []

    # 1. ZAP diff
    if baseline_zap_path:
        findings.extend(diff_zap_scans(baseline_zap_path, rescan_zap_path))

    # 2. Threat model extraction (supports JSON array/dict or plain text fallback)
    if threat_model_path:
        tm_data = load_structured_file(threat_model_path)
        if isinstance(tm_data, list):
            for idx, item in enumerate(tm_data, 1):
                findings.append(NormalizedFinding(
                    finding_id=f"TM-{idx}",
                    source="threat_model",
                    title=item.get("title", "Unnamed Threat"),
                    endpoint_or_component=item.get("component", ""),
                    stride_category=item.get("stride"),
                    severity=item.get("severity", "Medium"),
                    evidence=item.get("description", ""),
                ))

    # 3. Associate manual validation results
    if manual_val_path:
        val_data = load_structured_file(manual_val_path)
        if isinstance(val_data, list):
            findings = associate_manual_validations(findings, val_data)

    return AssessmentBundle(
        architecture_summary=arch_description.strip(),
        trust_boundaries=[b.strip() for b in trust_boundaries.splitlines() if b.strip()],
        implemented_mitigations=mitigations_summary.strip(),
        audience="top_management" if audience == "Top Management" else "security_engineer",
        findings=findings,
    )
