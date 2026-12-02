"""ProofMesh's versioned math-capability rubric and Host routing overrides."""

import fnmatch
import json
import re
from pathlib import Path

NODE_DIFFICULTIES = ("hard", "normal", "chore")
MODEL_TIERS = ("S", "A", "B", "C")
ALL_TIERS = (*MODEL_TIERS, "U")
TIER_RANKS = {"S": 4, "A": 3, "B": 2, "C": 1, "U": 0}
DIFFICULTY_TARGET_RANK = {"hard": 4, "normal": 2, "chore": 1}
SOURCES = ("FrontierMath v2 (Epoch AI)", "MathArena (ETH Zurich)")
LABELS = dict(zip(ALL_TIERS, ("frontier", "strong", "standard", "workhorse", "unknown")))
RUBRIC = {
    "S": "FrontierMath v2 ≥ 91% or MathArena ≥ 85% — apex research & olympiad math leaders",
    "A": "FrontierMath v2 85–91% or MathArena 70–85% — high-tier theorem provers",
    "B": "FrontierMath v2 70–85% or MathArena 50–70% — mid-tier provers",
    "C": "Baseline floor (deepseek-flash class: FrontierMath v2 ~60–70% / MathArena ~40–50%) for routine chores",
    "U": "Unknown or below the deepseek-flash math floor",
}

_GROUPS = {
    "S": """gpt-6.2-astra gpt-6-astra-pro gpt-6-astra gpt-6.1-astra gpt-6.2-sol gpt-6.1-sol
            gemini-4-neon claude-fable-5-2 claude-mythos-5-2 claude-opus-5-5""",
    "A": """gemini-4-carbon gpt-6.1-terra claude-fable-5-1 gpt-6-sol gpt-6 gemini-4 gemini-4-hydrogen
            gemini-4-argon deepseek-v4-pro-max claude-opus-4-8""",
    "B": """kimi-k3.1-pro deepseek-v4-pro deepseek-v4-flash-max claude-opus-5 gpt-6.2 gpt-5.6-sol
            gpt-5.5 gemini-3.1-pro gemini-3.1-pro-preview gemini-3-pro hy4-preview""",
    "C": """deepseek-flash deepseek-v4.1-flash deepseek-v4.1-flash-free deepseek-v4-flash glm-5.4 glm-5.3
            qwen4-max qwen3.8-max kimi-k3 minimax-m78 claude-sonnet-5""",
}
_CATALOG = {name: tier for tier, names in _GROUPS.items() for name in names.split()}
_ALIASES = {"gemini-neon": "gemini-4-neon", "big-fat-fish-v4.1-flash": "deepseek-v4.1-flash",
            "k3.1-pro": "kimi-k3.1-pro", "tencent-hunyuan-hy": "hy4-preview"}
_RULES = (
    ("S", re.compile(r"^(?:gpt-6\.[12]-astra|gpt-6-astra|gpt-6\.[12]-sol|gemini-4-neon|"
                     r"claude-(?:fable-5-2|mythos-5-2)|claude-opus-5-5)")),
    ("A", re.compile(r"^(?:gemini-4-(?:carbon|hydrogen|argon)|gpt-6(?:\.1-terra|-sol)?$|"
                     r"claude-fable-5-1|claude-opus-4-8|deepseek-v4-pro-max)")),
    ("B", re.compile(r"^(?:kimi-k3\.[1-9].*pro|deepseek-v4-(?:pro|flash-max)|claude-opus-5(?:-|$)|"
                     r"gemini-3.*pro|gpt-5\.[5-9]|hy4-preview)")),
    ("C", re.compile(r"^(?:deepseek-(?:v4(?:\.\d+)?-flash|flash)|glm-5\.[3-9]|qwen(?:4|3\.[89])-max|"
                     r"kimi-k3(?:-|$)|minimax-m78|claude-sonnet-5)")),
)


def canonical_model_name(value):
    if not isinstance(value, str):
        raise ValueError("expected a model name")
    name = re.sub(r"[\s_]+", "-", value.strip().lower())
    name = re.sub(r"^(?:(?:openai|codex|anthropic|google|deepseek|moonshot|minimax)/)+", "", name)
    name = re.sub(r"^(claude-[a-z]+-\d+)\.(\d+)", r"\1-\2", name)
    # Preserve catalog names such as qwen3-max when removing effort suffixes.
    while name not in _CATALOG and name != "qwen3-max" and name.endswith(("-low", "-medium", "-high", "-xhigh", "-max")):
        name = name.rsplit("-", 1)[0]
    return _ALIASES.get(name, name)


def validate_tier_overrides(overrides):
    if not isinstance(overrides, dict):
        raise ValueError("model tier overrides must be a JSON object")
    result = {}
    for key, tier in overrides.items():
        pattern = canonical_model_name(key)
        if (not re.fullmatch(r"[a-z0-9*?][a-z0-9.*?+:/-]{0,95}", pattern)
                or tier not in MODEL_TIERS or pattern in result):
            raise ValueError("invalid or duplicate model tier override")
        result[pattern] = tier
    return result


def load_tier_overrides(path):
    if path is None:
        return {}

    def unique_object(pairs):
        data = dict(pairs)
        if len(data) != len(pairs):
            raise ValueError("duplicate model tier override")
        return data

    return validate_tier_overrides(json.loads(Path(path).read_text(encoding="utf-8"), object_pairs_hook=unique_object))


def classify_model(model_id, overrides=None):
    name = canonical_model_name(model_id)
    tier = (overrides or {}).get(name)
    matched_by = "override"
    if tier is None and overrides:
        tier = next((value for pattern, value in overrides.items() if fnmatch.fnmatchcase(name, pattern)), None)
    if tier is None:
        tier = _CATALOG.get(name)
        matched_by = "catalog"
    if tier is None:
        tier = next((value for value, pattern in _RULES if pattern.search(name)), "U")
        matched_by = "unknown" if tier == "U" else "pattern"
    return dict(model_id=model_id, canonical_model=name, tier=tier, rank=TIER_RANKS[tier],
                label=LABELS[tier], matched_by=matched_by, benchmark_sources=list(SOURCES))


def tier_catalog_payload(overrides=None):
    tiers = {tier: dict(rank=TIER_RANKS[tier], label=LABELS[tier], description=RUBRIC[tier], models=[])
             for tier in ALL_TIERS}
    exact_overrides = [name for name in overrides or {} if "*" not in name and "?" not in name]
    for name in dict.fromkeys([*_CATALOG, *exact_overrides]):
        tier = classify_model(name, overrides)["tier"]
        tiers[tier]["models"].append(name)
    return dict(sources=list(SOURCES), tiers=tiers, difficulty_target_rank=dict(DIFFICULTY_TARGET_RANK))


def tier_distance(caller_tier, difficulty="normal", preferred_tier=None):
    target = TIER_RANKS[preferred_tier] if preferred_tier else DIFFICULTY_TARGET_RANK[difficulty]
    if caller_tier == "U":
        return 2 if difficulty == "hard" or preferred_tier in ("S", "A") else 0
    return abs(TIER_RANKS[caller_tier] - target)
