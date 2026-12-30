from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from core.schemas import AssessmentBundle, NormalizedFinding


@dataclass(frozen=True)
class KBEntry:
    entry_id: str
    title: str
    owasp_category: str
    wstg_ref: str
    cwes: tuple[str, ...]
    stride: tuple[str, ...]
    guidance: str
    keywords: tuple[str, ...]


DEFAULT_KB_ENTRIES: tuple[KBEntry, ...] = (
    KBEntry(
        entry_id="OWASP-A03-XSS",
        title="Cross-Site Scripting & Template Injection",
        owasp_category="A03:2021 Injection / A05:2025 Injection",
        wstg_ref="WSTG-INPV-01 / WSTG-INPV-02",
        cwes=("79", "80", "1336"),
        stride=("Tampering", "Spoofing"),
        guidance="Enforce context-aware output encoding (avoid raw unescaped template tags like EJS <%- %> unless sanitized), apply CSP, and validate sinks.",
        keywords=("xss", "script", "innerhtml", "ejs", "csp", "reflection", "stored", "dom"),
    ),
    KBEntry(
        entry_id="OWASP-A03-SQLI",
        title="SQL Injection & Improper Query Construction",
        owasp_category="A03:2021 Injection / A05:2025 Injection",
        wstg_ref="WSTG-INPV-05",
        cwes=("89", "564"),
        stride=("Tampering", "Information Disclosure"),
        guidance="Use parameterized queries/prepared statements exclusively, enforce least-privilege DB accounts, and verify ORM raw-query helpers.",
        keywords=("sql", "sqli", "query", "mariadb", "mysql", "union", "prepared"),
    ),
    KBEntry(
        entry_id="OWASP-A01-AUTHZ",
        title="Broken Access Control & Missing CSRF Protection",
        owasp_category="A01:2021 Broken Access Control",
        wstg_ref="WSTG-ATHZ-01 / WSTG-SESS-05",
        cwes=("284", "352", "639", "862"),
        stride=("Elevation of Privilege", "Tampering"),
        guidance="Verify server-side ownership/role checks on every route, enforce SameSite cookies or anti-CSRF tokens on state-changing requests, and avoid client-only guards.",
        keywords=("csrf", "idor", "auth", "authorization", "access control", "privilege", "session", "cookie"),
    ),
    KBEntry(
        entry_id="OWASP-A05-MISCONFIG",
        title="Security Misconfiguration & Missing Transport/Header Controls",
        owasp_category="A05:2021 Security Misconfiguration",
        wstg_ref="WSTG-CONF-07 / WSTG-CRYP-01",
        cwes=("16", "319", "693", "1004"),
        stride=("Information Disclosure", "Tampering"),
        guidance="Enable security headers (HSTS, X-Content-Type-Options, frame guards), disable verbose stack traces/directory listing, and enforce TLS end-to-end.",
        keywords=("header", "hsts", "clickjacking", "frame", "tls", "ssl", "cors", "debug", "banner"),
    ),
    KBEntry(
        entry_id="OWASP-A07-AUTHN",
        title="Authentication Weaknesses & Session Handling",
        owasp_category="A07:2021 Identification and Authentication Failures",
        wstg_ref="WSTG-ATHN-01 / WSTG-SESS-03",
        cwes=("287", "384", "613", "798"),
        stride=("Spoofing", "Elevation of Privilege"),
        guidance="Rotate session IDs on login, use HttpOnly/Secure flags, block hardcoded credentials/API keys, and add rate limiting + MFA on auth endpoints.",
        keywords=("login", "password", "token", "jwt", "secret", "credential", "brute", "session"),
    ),
    KBEntry(
        entry_id="OWASP-A10-SSRF",
        title="Server-Side Request Forgery (SSRF)",
        owasp_category="A10:2021 SSRF",
        wstg_ref="WSTG-INPV-19",
        cwes=("918",),
        stride=("Information Disclosure", "Spoofing"),
        guidance="Allowlist target hosts/schemes, block link-local/metadata IP ranges (e.g., 169.254.169.254), and disable automatic redirects to internal targets.",
        keywords=("ssrf", "webhook", "url", "fetch", "metadata", "redirect"),
    ),
)


class SecurityKnowledgeBase:
    def __init__(self, kb_path: str | Path | None = None) -> None:
        self.entries: list[KBEntry] = list(DEFAULT_KB_ENTRIES)
        if kb_path:
            path = Path(kb_path)
            if path.exists():
                self.entries.extend(self._load_json_entries(path))

    @staticmethod
    def _load_json_entries(path: Path) -> list[KBEntry]:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        items = data if isinstance(data, list) else data.get("entries", [])
        loaded: list[KBEntry] = []
        for idx, item in enumerate(items, 1):
            if not isinstance(item, dict):
                continue
            cwes = tuple(str(c).lstrip("CcWwEe-:") for c in item.get("cwes", []) if str(c).strip())
            stride = tuple(str(s) for s in item.get("stride", []) if str(s).strip())
            keywords = tuple(str(k).lower() for k in item.get("keywords", []) if str(k).strip())
            loaded.append(
                KBEntry(
                    entry_id=str(item.get("id") or f"KB-{idx}"),
                    title=str(item.get("title") or "Custom Security Rule"),
                    owasp_category=str(item.get("owasp_category") or "General OWASP"),
                    wstg_ref=str(item.get("wstg_ref") or "WSTG"),
                    cwes=cwes,
                    stride=stride,
                    guidance=str(item.get("guidance") or ""),
                    keywords=keywords,
                )
            )
        return loaded

    def retrieve_for_findings(
        self,
        findings: Iterable[NormalizedFinding],
        extra_context: str = "",
        top_k: int = 5,
    ) -> list[KBEntry]:
        finding_list = list(findings)
        cwe_set = {f.cwe_id.strip() for f in finding_list if f.cwe_id}
        stride_set = {f.stride_category.lower() for f in finding_list if f.stride_category}
        corpus = " ".join(
            [extra_context.lower()]
            + [f"{f.title} {f.endpoint_or_component} {f.evidence}".lower() for f in finding_list]
        )
        tokens = set(re.findall(r"[a-z0-9_-]{3,}", corpus))

        scored: list[tuple[int, KBEntry]] = []
        for entry in self.entries:
            score = 0
            if cwe_set.intersection(entry.cwes):
                score += 6
            if stride_set.intersection({s.lower() for s in entry.stride}):
                score += 3
            for kw in entry.keywords:
                if " " in kw and kw in corpus:
                    score += 3
                elif kw in tokens:
                    score += 2
            if score > 0:
                scored.append((score, entry))

        scored.sort(key=lambda pair: pair[0], reverse=True)
        return [entry for _, entry in scored[:top_k]]

    def format_prompt_context(self, bundle: AssessmentBundle, top_k: int = 5) -> str:
        extra = f"{bundle.architecture_summary} {bundle.implemented_mitigations} {' '.join(bundle.trust_boundaries)}"
        matches = self.retrieve_for_findings(bundle.findings, extra_context=extra, top_k=top_k)
        if not matches:
            return "No specific KB matches triggered; apply OWASP Top 10 and STRIDE baseline controls."

        lines = ["### Relevant Security Knowledge Base References"]
        for m in matches:
            cwe_str = ", ".join(f"CWE-{c}" for c in m.cwes) if m.cwes else "N/A"
            lines.append(
                f"- **[{m.entry_id}] {m.title}** ({m.owasp_category} | {m.wstg_ref} | {cwe_str}): {m.guidance}"
            )
        return "\n".join(lines)
