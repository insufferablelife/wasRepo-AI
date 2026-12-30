from __future__ import annotations

import json
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

ENTERPRISE_STIX_URL = (
    "https://raw.githubusercontent.com/mitre/cti/master/"
    "enterprise-attack/enterprise-attack.json"
)


@dataclass(frozen=True)
class AttackTechnique:
    technique_id: str          # e.g., T1059, T1059.001
    name: str
    tactics: tuple[str, ...]   # e.g., ("execution",)
    platforms: tuple[str, ...] # e.g., ("Linux", "Windows", "Network")
    description: str
    is_subtechnique: bool


class MitreAttackCatalog:
    def __init__(
        self,
        cache_path: str | Path = "data/cache/enterprise-attack.json",
        url: str = ENTERPRISE_STIX_URL,
        include_revoked_or_deprecated: bool = False,
    ) -> None:
        self.cache_path = Path(cache_path)
        self.url = url
        self.include_revoked_or_deprecated = include_revoked_or_deprecated
        self.techniques: list[AttackTechnique] = []

    def ensure_cached(self, force_refresh: bool = False) -> Path:
        if self.cache_path.exists() and not force_refresh:
            return self.cache_path
        self.cache_path.parent.mkdir(parents=True, exist_ok=True)
        req = urllib.request.Request(self.url, headers={"User-Agent": "security-review-assistant"})
        with urllib.request.urlopen(req, timeout=60) as resp:
            self.cache_path.write_bytes(resp.read())
        return self.cache_path

    def load(self, auto_download: bool = True, force_refresh: bool = False) -> list[AttackTechnique]:
        if not self.cache_path.exists() or force_refresh:
            if not auto_download:
                return []
            self.ensure_cached(force_refresh=force_refresh)

        bundle = json.loads(self.cache_path.read_text(encoding="utf-8", errors="replace"))
        objects = bundle.get("objects", [])
        parsed: list[AttackTechnique] = []

        for obj in objects:
            if obj.get("type") != "attack-pattern":
                continue
            if not self.include_revoked_or_deprecated:
                if obj.get("revoked") or obj.get("x_mitre_deprecated"):
                    continue

            ext_id = ""
            for ref in obj.get("external_references", []):
                if ref.get("source_name") == "mitre-attack":
                    ext_id = ref.get("external_id", "")
                    break
            if not ext_id:
                continue

            tactics = tuple(
                phase.get("phase_name", "").lower()
                for phase in obj.get("kill_chain_phases", [])
                if phase.get("kill_chain_name") == "mitre-attack"
            )
            platforms = tuple(obj.get("x_mitre_platforms", []) or [])
            desc = (obj.get("description") or "").replace("\n", " ").strip()

            parsed.append(
                AttackTechnique(
                    technique_id=ext_id,
                    name=obj.get("name", ""),
                    tactics=tactics,
                    platforms=platforms,
                    description=desc,
                    is_subtechnique="." in ext_id,
                )
            )

        self.techniques = parsed
        return self.techniques

    def filter_techniques(
        self,
        tactics: Iterable[str] = (),
        platforms_or_components: Iterable[str] = (),
        keywords: Iterable[str] = (),
        limit: int = 12,
    ) -> list[AttackTechnique]:
        tactic_set = {t.strip().lower().replace(" ", "-") for t in tactics if t.strip()}
        comp_terms = [c.strip().lower() for c in platforms_or_components if c.strip()]
        kw_terms = [k.strip().lower() for k in keywords if k.strip()]

        scored: list[tuple[int, AttackTechnique]] = []
        for tech in self.techniques:
            score = 0
            if tactic_set and tactic_set.intersection(tech.tactics):
                score += 4

            haystack_plat = " ".join(tech.platforms).lower()
            haystack_text = f"{tech.name} {tech.description}".lower()

            if any(c in haystack_plat for c in comp_terms):
                score += 3
            if any(c in haystack_text for c in comp_terms):
                score += 1
            if any(k in haystack_text for k in kw_terms):
                score += 2

            if score > 0:
                scored.append((score, tech))

        scored.sort(key=lambda pair: (-pair[0], pair[1].technique_id))
        return [tech for _, tech in scored[:limit]]
