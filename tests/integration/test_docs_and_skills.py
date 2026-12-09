from __future__ import annotations

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]

EXPECTED_SKILLS = [
    "mcp-sentinel-policy-engineering",
    "mcp-sentinel-gateway-operations",
    "mcp-sentinel-security-investigation",
    "mcp-sentinel-development",
]

EXPECTED_DOCS = [
    "README.md",
    "CONTRIBUTING.md",
    "SECURITY.md",
    "CODE_OF_CONDUCT.md",
    "CHANGELOG.md",
    "docs/installation.md",
    "docs/architecture.md",
    "docs/security.md",
    "docs/troubleshooting.md",
    "docs/evidence.md",
    "docs/attack_lab.md",
    "docs/replay.md",
    "docs/api.md",
    "docs/dashboard.md",
]


def test_agent_skills_have_valid_frontmatter() -> None:
    for name in EXPECTED_SKILLS:
        skill_md = ROOT / "skills" / name / "SKILL.md"
        assert skill_md.exists(), f"missing {skill_md}"
        text = skill_md.read_text(encoding="utf-8")
        assert text.startswith("---\n"), f"{skill_md} missing YAML frontmatter"
        _, fm_raw, body = text.split("---", 2)
        fm = yaml.safe_load(fm_raw)
        assert fm["name"] == name
        assert isinstance(fm["description"], str) and len(fm["description"]) > 10
        assert len(body.strip()) > 50


def test_required_docs_and_readme_links_exist() -> None:
    for rel in EXPECTED_DOCS:
        assert (ROOT / rel).exists(), f"missing {rel}"

    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    for target in re.findall(r"\[[^\]]+\]\(([^)]+)\)", readme):
        if target.startswith(("http://", "https://", "#")):
            continue
        assert (ROOT / target).exists(), f"broken README link: {target}"
