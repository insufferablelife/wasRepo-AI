from __future__ import annotations

import json
import os
import re
import uuid
import urllib.request
from pathlib import Path
import gradio as gr

from core.consolidator import build_assessment_bundle
from core.knowledge_base import SecurityKnowledgeBase

try:
    from core.mitre_loader import MitreAttackCatalog
except ImportError:
    MitreAttackCatalog = None  # type: ignore[assignment]

ALLOWED_CODE_EXTS = (".html", ".json", ".ejs", ".js")
MODEL_PATH = Path("models/Qwen2.5-3B-Instruct.Q4_K_M.gguf")
KB_PATH = Path("data/owasp_kb.json")
MITRE_CACHE_PATH = Path("data/cache/enterprise-attack.json")
MITRE_AUTO_DOWNLOAD = os.environ.get("MITRE_AUTO_DOWNLOAD", "0").lower() in ("1", "true", "yes")

LLM_BASE_URL = os.environ.get("LLM_BASE_URL", "http://127.0.0.1:8080/v1")
LLM_MODEL = os.environ.get("LLM_MODEL", MODEL_PATH.name)
LLM_API_KEY = os.environ.get("LLM_API_KEY", "")

SECURITY_SYSTEM_PROMPT = (
    "You are an application security analyst and code reviewer. "
    "Analyze source code (.js, .ejs, .html), threat models, manual validations, and OWASP ZAP reports. "
    "Identify concrete vulnerabilities, weak mitigations, STRIDE, OWASP Top 10:2025, and MITRE ATT&CK mappings, "
    "risk suggestions, and remediation steps. Separate confirmed evidence from assumptions."
)

STRIDE_TO_TACTICS: dict[str, tuple[str, ...]] = {
    "spoofing": ("initial-access", "credential-access"),
    "tampering": ("execution", "persistence", "defense-evasion"),
    "repudiation": ("defense-evasion",),
    "information disclosure": ("discovery", "collection", "exfiltration"),
    "denial of service": ("impact",),
    "elevation of privilege": ("privilege-escalation", "lateral-movement"),
}

kb = SecurityKnowledgeBase(kb_path=KB_PATH if KB_PATH.exists() else None)

_mitre_catalog = None
_mitre_loaded = False
_mitre_status = "Not loaded"


def get_mitre_context(bundle, limit: int = 8) -> str:
    """Load cached MITRE ATT&CK STIX data and format techniques matching the bundle."""
    global _mitre_catalog, _mitre_loaded, _mitre_status

    if MitreAttackCatalog is None:
        return "MITRE ATT&CK context unavailable (`core/mitre_loader.py` not found)."

    if not _mitre_loaded:
        _mitre_loaded = True
        try:
            catalog = MitreAttackCatalog(cache_path=MITRE_CACHE_PATH)
            catalog.load(auto_download=MITRE_AUTO_DOWNLOAD)
            _mitre_catalog = catalog
            _mitre_status = f"Loaded {len(catalog.techniques)} techniques"
        except Exception as exc:
            _mitre_catalog = None
            _mitre_status = f"Unavailable ({exc})"

    if _mitre_catalog is None or not _mitre_catalog.techniques:
        return (
            f"MITRE ATT&CK context skipped ({_mitre_status}). "
            f"Place STIX bundle at `{MITRE_CACHE_PATH}` or set `MITRE_AUTO_DOWNLOAD=1`."
        )

    tactics: set[str] = set()
    keywords: set[str] = set()
    components: set[str] = set()

    for boundary in bundle.trust_boundaries:
        for part in re.split(r"->|,", boundary):
            cleaned = part.strip().lower()
            if cleaned:
                components.add(cleaned)

    for token in re.findall(r"[a-z0-9_-]{3,}", bundle.architecture_summary.lower()):
        if token in {"express", "node", "mariadb", "mysql", "api", "jwt", "auth", "cookie", "webhook", "proxy"}:
            components.add(token)

    for f in bundle.findings:
        if f.stride_category:
            tactics.update(STRIDE_TO_TACTICS.get(f.stride_category.strip().lower(), ()))
        if f.endpoint_or_component:
            components.add(f.endpoint_or_component.lower())
        for kw in re.findall(r"[a-z0-9_-]{4,}", f"{f.title} {f.evidence}".lower()):
            if kw not in {"this", "that", "with", "from", "have", "been", "alert", "found"}:
                keywords.add(kw)

    if not tactics:
        tactics = {"initial-access", "execution", "credential-access", "privilege-escalation"}

    matches = _mitre_catalog.filter_techniques(
        tactics=sorted(tactics),
        platforms_or_components=list(components)[:12],
        keywords=list(keywords)[:15],
        limit=limit,
    )
    if not matches:
        return f"MITRE ATT&CK ({_mitre_status}): No direct technique matches."

    lines = [f"### Relevant MITRE ATT&CK Techniques ({_mitre_status})"]
    for tech in matches:
        tactic_str = ", ".join(tech.tactics) if tech.tactics else "n/a"
        desc = tech.description[:150].rstrip()
        if len(tech.description) > 150:
            desc += "..."
        lines.append(f"- **[{tech.technique_id}] {tech.name}** ({tactic_str}): {desc}")
    return "\n".join(lines)


def _file_path(f) -> str | None:
    if not f:
        return None
    if isinstance(f, (list, tuple)):
        f = f[0] if f else None
    if not f:
        return None
    return f.name if hasattr(f, "name") else str(f)


def parse_code_uploads(files) -> tuple[str, list[str]]:
    if not files:
        return "", []
    file_list = files if isinstance(files, list) else [files]
    sections, names = [], []
    for f in file_list:
        p = _file_path(f)
        if not p:
            continue
        lower = p.lower()
        if not lower.endswith(ALLOWED_CODE_EXTS):
            continue
        raw = Path(p).read_text(encoding="utf-8", errors="replace")
        names.append(Path(p).name)
        if lower.endswith(".json"):
            try:
                data = json.loads(raw)
                if isinstance(data, dict) and "site" in data:
                    alerts = []
                    for site in data.get("site", []):
                        for alert in site.get("alerts", []):
                            alerts.append({
                                "risk": alert.get("riskdesc", alert.get("riskcode")),
                                "name": alert.get("name"),
                                "cwe": alert.get("cweid"),
                                "count": len(alert.get("instances", [])),
                                "solution": re.sub(r"<[^>]+>", " ", alert.get("solution", "")).strip()[:200],
                            })
                    sections.append(f"### ZAP JSON ({Path(p).name})\n```json\n{json.dumps(alerts[:30], indent=2)}\n```")
                    continue
            except json.JSONDecodeError:
                pass
        sections.append(f"### File: {Path(p).name}\n```\n{raw[:6000]}\n```")
    combined = "\n\n".join(sections)
    return combined[:22000], names


def stream_llm_reply(messages: list[dict[str, str]]):
    endpoint = f"{LLM_BASE_URL.rstrip('/')}/chat/completions"
    payload = json.dumps({
        "model": LLM_MODEL,
        "messages": messages,
        "max_tokens": 1024,
        "temperature": 0.2,
        "stream": True,
    }).encode("utf-8")

    headers = {"Content-Type": "application/json"}
    if LLM_API_KEY:
        headers["Authorization"] = f"Bearer {LLM_API_KEY}"

    req = urllib.request.Request(endpoint, data=payload, headers=headers, method="POST")

    try:
        partial = ""
        with urllib.request.urlopen(req, timeout=120) as resp:
            for raw_line in resp:
                line = raw_line.decode("utf-8", errors="replace").strip()
                if not line.startswith("data: "):
                    continue
                data = line[6:]
                if data == "[DONE]":
                    break
                chunk = json.loads(data)
                delta = chunk.get("choices", [{}])[0].get("delta", {})
                if "content" in delta:
                    partial += delta["content"]
                    yield partial
        if not partial:
            yield "Connected to LLM endpoint, but no content tokens were returned."
    except Exception as exc:
        model_hint = (
            f"Found `{MODEL_PATH}` on disk."
            if MODEL_PATH.exists()
            else f"Model file not found at `{MODEL_PATH}`."
        )
        yield (
            f"**LLM endpoint unreachable (`{endpoint}`):** {exc}\n\n"
            f"{model_hint} Start Ollama (`ollama serve`, `LLM_BASE_URL=http://127.0.0.1:11434/v1`) "
            "or `llama-server` and set `LLM_MODEL` if needed."
        )


def new_session(title: str = "Audit #1") -> dict:
    return {"id": str(uuid.uuid4())[:8], "title": title, "messages": []}


def create_new_chat(sessions, active_id):
    entry = new_session(f"Audit #{len(sessions) + 1}")
    sessions = [entry] + list(sessions)
    choices = [(s["title"], s["id"]) for s in sessions]
    return sessions, entry["id"], gr.Radio(choices=choices, value=entry["id"]), []


def switch_chat(selected_id, sessions):
    for s in sessions:
        if s["id"] == selected_id:
            return selected_id, s["messages"]
    return (sessions[0]["id"], sessions[0]["messages"]) if sessions else ("", [])


def _save_to_session(sessions, active_id, history, fallback_title: str):
    updated = []
    for s in sessions:
        if s["id"] == active_id:
            title = s["title"]
            if not s["messages"] and fallback_title:
                title = (fallback_title[:28] + "…") if len(fallback_title) > 28 else fallback_title
            updated.append({**s, "title": title, "messages": history})
        else:
            updated.append(s)
    return updated


def run_bundle_review(
    arch, trust, mitigations, audience,
    dfd_file, threat_file, zap_base, zap_rescan, manual_val,
    history, sessions, active_id,
):
    bundle = build_assessment_bundle(
        arch_description=arch or "",
        trust_boundaries=trust or "",
        mitigations_summary=mitigations or "",
        audience=audience or "Security Engineer",
        baseline_zap_path=_file_path(zap_base),
        rescan_zap_path=_file_path(zap_rescan),
        threat_model_path=_file_path(threat_file),
        manual_val_path=_file_path(manual_val),
    )

    kb_context = kb.format_prompt_context(bundle)
    mitre_context = get_mitre_context(bundle)
    counts = {"resolved": 0, "persistent": 0, "new": 0, "manual_only": 0}
    for f in bundle.findings:
        counts[f.status] = counts.get(f.status, 0) + 1

    dfd_path = _file_path(dfd_file)
    dfd_note = f"DFD uploaded: {Path(dfd_path).name}" if dfd_path else "No DFD file attached."

    summary_json = json.dumps(
        {
            "audience": bundle.audience,
            "counts": counts,
            "trust_boundaries": bundle.trust_boundaries,
            "mitigations": bundle.implemented_mitigations,
            "findings": [f.model_dump() for f in bundle.findings[:40]],
        },
        indent=2,
    )

    audience_instruction = (
        "Write an executive brief for Top Management: risk posture, resolved/persistent/new counts, "
        "business impact, and prioritized actions."
        if bundle.audience == "top_management"
        else "Write a technical review for a Security Engineer: missing threats, weak mitigations, "
        "STRIDE, OWASP Top 10:2025, and MITRE ATT&CK mappings, risk suggestions, and remediation review."
    )

    user_display = f"Consolidated assessment ({len(bundle.findings)} findings, audience: {audience}). {dfd_note}"
    prompt_payload = (
        f"{audience_instruction}\n\n"
        f"Architecture: {bundle.architecture_summary}\n"
        f"{dfd_note}\n\n"
        f"{kb_context}\n\n"
        f"{mitre_context}\n\n"
        f"Consolidated Bundle:\n```json\n{summary_json}\n```"
    )

    working_history = list(history) + [
        {"role": "user", "content": user_display},
        {"role": "assistant", "content": ""},
    ]

    llm_messages = [{"role": "system", "content": SECURITY_SYSTEM_PROMPT}]
    for turn in history:
        if turn.get("role") in ("user", "assistant"):
            llm_messages.append({"role": turn["role"], "content": turn["content"]})
    llm_messages.append({"role": "user", "content": prompt_payload})

    for reply in stream_llm_reply(llm_messages):
        working_history[-1] = {"role": "assistant", "content": reply}
        yield working_history, sessions, gr.update(), summary_json

    new_sessions = _save_to_session(sessions, active_id, working_history, f"Bundle ({audience})")
    choices = [(s["title"], s["id"]) for s in new_sessions]
    yield working_history, new_sessions, gr.Radio(choices=choices, value=active_id), summary_json


def run_chat_review(message, files, history, sessions, active_id):
    text = (message or "").strip()
    attachments, names = parse_code_uploads(files)
    if not text and not attachments:
        yield history, sessions, gr.update()
        return

    prompt = text or "Review the uploaded code/report for security vulnerabilities and fixes."
    display = prompt + (f"\n\n*Attached:* `{', '.join(names)}`" if names else "")
    full_user = f"{prompt}\n\n{attachments}" if attachments else prompt

    working_history = list(history) + [
        {"role": "user", "content": display},
        {"role": "assistant", "content": ""},
    ]

    llm_messages = [{"role": "system", "content": SECURITY_SYSTEM_PROMPT}]
    for turn in history:
        if turn.get("role") in ("user", "assistant"):
            llm_messages.append({"role": turn["role"], "content": turn["content"]})
    llm_messages.append({"role": "user", "content": full_user})

    for reply in stream_llm_reply(llm_messages):
        working_history[-1] = {"role": "assistant", "content": reply}
        yield working_history, sessions, gr.update()

    new_sessions = _save_to_session(sessions, active_id, working_history, names[0] if names else text)
    choices = [(s["title"], s["id"]) for s in new_sessions]
    yield working_history, new_sessions, gr.Radio(choices=choices, value=active_id)


with gr.Blocks(title="Security Review Assistant") as demo:
    first_session = new_session("Audit #1")
    sessions_state = gr.State([first_session])
    active_id_state = gr.State(first_session["id"])

    with gr.Row():
        with gr.Column(scale=1, min_width=240):
            gr.Markdown("### Chat History")
            new_chat_btn = gr.Button("+ New Audit Chat", variant="primary")
            history_selector = gr.Radio(
                choices=[(first_session["title"], first_session["id"])],
                value=first_session["id"],
                label="Sessions",
                interactive=True,
            )

        with gr.Column(scale=4):
            gr.Markdown("## Security Review Assistant")
            gr.Markdown(f"Endpoint: `{LLM_BASE_URL}` | Model: `{LLM_MODEL}`")

            with gr.Tabs():
                with gr.Tab("1. Assessment Intake"):
                    arch_input = gr.Textbox(
                        label="System Architecture Description",
                        placeholder="Describe tech stack, auth flow, APIs, database, and external services...",
                        lines=3,
                    )
                    trust_input = gr.Textbox(
                        label="Trust Boundaries (one per line)",
                        placeholder="Browser -> Express API\nExpress API -> MariaDB",
                        lines=2,
                    )
                    mitigations_input = gr.Textbox(
                        label="Implemented Mitigation Summary (Optional)",
                        placeholder="e.g., Prepared statements, Helmet headers, CSRF tokens...",
                        lines=2,
                    )
                    audience_radio = gr.Radio(
                        choices=["Security Engineer", "Top Management"],
                        value="Security Engineer",
                        label="Target Report Audience",
                    )

                    with gr.Row():
                        dfd_upload = gr.File(label="DFD / Architecture Diagram", file_types=[".png", ".jpg", ".svg", ".pdf"])
                        threat_upload = gr.File(label="Threat Model (.json, .txt, .md)", file_types=[".json", ".txt", ".md"])
                    with gr.Row():
                        zap_baseline_upload = gr.File(label="ZAP Baseline Report (.json, .html)", file_types=[".json", ".html"])
                        zap_rescan_upload = gr.File(label="ZAP Rescan Report (Optional, .json, .html)", file_types=[".json", ".html"])
                        manual_val_upload = gr.File(label="Manual Validation Results (.json, .txt)", file_types=[".json", ".txt"])

                    run_bundle_btn = gr.Button("Consolidate & Run AI Security Review", variant="primary")
                    bundle_preview = gr.Code(label="Consolidated Assessment JSON", language="json", lines=10)

                with gr.Tab("2. Review Chat & Source Code"):
                    chatbot = gr.Chatbot(height=480)
                    code_upload = gr.File(
                        label="Upload Source Code or ZAP Report (.html, .json, .ejs, .js)",
                        file_types=[".html", ".json", ".ejs", ".js"],
                        file_count="multiple",
                    )
                    with gr.Row():
                        msg_input = gr.Textbox(
                            placeholder="Ask for vulnerability triage, XSS/SQLi checks, or remediation...",
                            scale=5,
                            lines=2,
                        )
                        send_btn = gr.Button("Analyze", variant="primary", scale=1)

    new_chat_btn.click(
        fn=create_new_chat,
        inputs=[sessions_state, active_id_state],
        outputs=[sessions_state, active_id_state, history_selector, chatbot],
    )

    history_selector.change(
        fn=switch_chat,
        inputs=[history_selector, sessions_state],
        outputs=[active_id_state, chatbot],
    )

    run_bundle_btn.click(
        fn=run_bundle_review,
        inputs=[
            arch_input, trust_input, mitigations_input, audience_radio,
            dfd_upload, threat_upload, zap_baseline_upload, zap_rescan_upload, manual_val_upload,
            chatbot, sessions_state, active_id_state,
        ],
        outputs=[chatbot, sessions_state, history_selector, bundle_preview],
    )

    send_btn.click(
        fn=run_chat_review,
        inputs=[msg_input, code_upload, chatbot, sessions_state, active_id_state],
        outputs=[chatbot, sessions_state, history_selector],
    ).then(lambda: "", outputs=[msg_input])

if __name__ == "__main__":
    port = int(os.environ.get("GRADIO_SERVER_PORT", "7860"))
    demo.launch(server_name="127.0.0.1", server_port=port)
