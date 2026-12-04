"""Three-tier claim and gap ledger loading, validation, and worker normalization."""

import tomllib

from . import evidence, surfaces

CLAIM_TIERS = frozenset({"confirmed", "inferred", "gap"})
CLAIM_CHECK_KINDS = frozenset({"journey", "vector", "outcome", "fault"})
_ALLOWED_CLAIM_KEYS = frozenset({"id", "tier", "surface", "checks", "waived", "reason"})


def _has_control(text):
    return any(char in text for char in "\r\n\0")


def _line_str(value, label):
    if not isinstance(value, str) or not value or _has_control(value):
        raise ValueError(f"invalid {label}")
    return value


def _parse_check_ref(raw_ref):
    if isinstance(raw_ref, list):
        if len(raw_ref) != 2:
            raise ValueError("claim check reference list must have 2 elements")
        kind = _line_str(raw_ref[0], "claim check kind")
        ref_id = _line_str(raw_ref[1], "claim check target")
    elif isinstance(raw_ref, str):
        text = _line_str(raw_ref, "claim check reference")
        if ":" not in text:
            raise ValueError(f"claim check reference must have '<kind>:<id>' form: {text!r}")
        kind, ref_id = text.split(":", 1)
        if not ref_id or _has_control(ref_id):
            raise ValueError(f"invalid claim check target in {text!r}")
    else:
        raise ValueError("claim check reference must be a '<kind>:<id>' string")
    if kind not in CLAIM_CHECK_KINDS:
        raise ValueError(f"unsupported claim check kind {kind!r}; expected one of {sorted(CLAIM_CHECK_KINDS)}")
    return [kind, ref_id]


def normalize_claim(raw_claim):
    """Validate and normalize a single claim entry to worker.shen's ClaimsSpec tuple."""
    if not isinstance(raw_claim, dict):
        raise ValueError("each claim entry must be a table/object")
    unknown = set(raw_claim) - _ALLOWED_CLAIM_KEYS
    if unknown:
        raise ValueError(f"claim contains unknown keys: {sorted(unknown)}")

    claim_id = _line_str(raw_claim.get("id"), "claim id")
    tier = raw_claim.get("tier")
    if tier not in CLAIM_TIERS:
        raise ValueError(f"claim {claim_id!r} has invalid tier {tier!r}; expected one of {sorted(CLAIM_TIERS)}")

    raw_surface = raw_claim.get("surface")
    if raw_surface is None:
        norm_surface = None
    else:
        parsed_surface = surfaces.parse_surface(raw_surface, template=True)
        norm_surface = surfaces.shape(parsed_surface)

    raw_checks = raw_claim.get("checks", [])
    if not isinstance(raw_checks, list):
        raise ValueError(f"claim {claim_id!r} checks must be a list")
    bound_refs = [_parse_check_ref(item) for item in raw_checks]

    if "waived" not in raw_claim or type(raw_claim["waived"]) is not bool:
        raise ValueError(f"claim {claim_id!r} requires an explicit boolean 'waived' field")
    waived = raw_claim["waived"]

    raw_reason = raw_claim.get("reason")
    if raw_reason is None:
        reason = None
    else:
        if not isinstance(raw_reason, str) or _has_control(raw_reason):
            raise ValueError(f"claim {claim_id!r} reason must be a single-line string")
        reason = raw_reason if raw_reason != "" else None

    return [claim_id, tier, norm_surface, bound_refs, waived, reason]


def load_claims_file(policy_root, claims_file_spec):
    """Load and SHA-256 verify an external [claims_file] inside Policy Root."""
    if claims_file_spec is None:
        return []
    if not isinstance(claims_file_spec, dict) or set(claims_file_spec) != {"path", "sha256"}:
        raise ValueError("[claims_file] requires exact keys 'path' and 'sha256'")
    rel_path = claims_file_spec["path"]
    expected_sha256 = claims_file_spec["sha256"]
    if not isinstance(expected_sha256, str) or not evidence.DIGEST.fullmatch(expected_sha256):
        raise ValueError("[claims_file].sha256 must be a 64-hex SHA-256 digest")

    resolved = evidence.confine_path(policy_root, rel_path, must_exist=True)
    raw_bytes = evidence._read_regular_nofollow(resolved)
    if evidence.digest(raw_bytes) != expected_sha256:
        raise ValueError("claims_file sha256 mismatch")

    suffix = resolved.suffix.lower()
    if suffix == ".json":
        parsed = evidence.parse(raw_bytes)
        if isinstance(parsed, dict):
            if set(parsed) != {"claims"} or not isinstance(parsed["claims"], list):
                raise ValueError("JSON claims_file object must have exact key 'claims' list")
            return parsed["claims"]
        if isinstance(parsed, list):
            return parsed
        raise ValueError("JSON claims_file must be a list or {'claims': [...]} object")

    if suffix == ".toml":
        parsed = tomllib.loads(raw_bytes.decode("utf-8"))
        if not isinstance(parsed, dict) or "claims" not in parsed or not isinstance(parsed["claims"], list):
            raise ValueError("TOML claims_file must define [[claims]]")
        if set(parsed) != {"claims"}:
            raise ValueError("TOML claims_file may only contain [[claims]]")
        return parsed["claims"]

    raise ValueError("claims_file must have .toml or .json extension")


def load_claims(policy_root, config):
    """Load and normalize [[claims]] and optional [claims_file] into ClaimsSpec for worker.shen."""
    if not isinstance(config, dict):
        raise ValueError("config must be a mapping")
    inline_claims = config.get("claims", [])
    if not isinstance(inline_claims, list):
        raise ValueError("[[claims]] must be a list of claim tables")
    file_claims = load_claims_file(policy_root, config.get("claims_file"))

    normalized = []
    seen_ids = set()
    for raw_claim in [*inline_claims, *file_claims]:
        item = normalize_claim(raw_claim)
        claim_id = item[0]
        if claim_id in seen_ids:
            raise ValueError(f"duplicate claim id: {claim_id!r}")
        seen_ids.add(claim_id)
        normalized.append(item)
    return normalized
