"""FODA feature variability parsing, profile constraint validation, and worker spec builder."""

from . import surfaces


class FeatureValidationError(ValueError):
    """Raised when FODA configuration or active profile constraints are invalid."""


_ALLOWED_TOP_KEYS = frozenset({
    "active",
    "mandatory",
    "optional",
    "alt",
    "or",
    "requires",
    "excludes",
    "profiles",
    "surfaces",
})


def _has_control(text):
    return any(char in text for char in "\r\n\0")


def _validate_feature_name(value, label="feature name"):
    if not isinstance(value, str) or not value or _has_control(value) or value.strip() != value:
        raise FeatureValidationError(f"invalid {label}: {value!r}")
    return value


def _validate_feature_list(raw, label):
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise FeatureValidationError(f"features.{label} must be a list")
    items = []
    seen = set()
    for item in raw:
        name = _validate_feature_name(item, f"features.{label} entry")
        if name in seen:
            raise FeatureValidationError(f"duplicate feature {name!r} in features.{label}")
        seen.add(name)
        items.append(name)
    return items


def _validate_groups(raw, label):
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise FeatureValidationError(f"features.{label} must be a list of [group_name, [features...]]")
    groups = []
    seen_groups = set()
    for entry in raw:
        if not isinstance(entry, list) or len(entry) != 2:
            raise FeatureValidationError(f"features.{label} entry must be [group_name, [features...]]")
        group_name = _validate_feature_name(entry[0], f"features.{label} group name")
        if group_name in seen_groups:
            raise FeatureValidationError(f"duplicate {label} group {group_name!r}")
        seen_groups.add(group_name)
        members = _validate_feature_list(entry[1], f"{label}.{group_name}")
        if not members:
            raise FeatureValidationError(f"features.{label} group {group_name!r} must be nonempty")
        groups.append((group_name, members))
    return groups


def _validate_pairs(raw, label, known_features):
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise FeatureValidationError(f"features.{label} must be a list of [feature_a, feature_b]")
    pairs = []
    for entry in raw:
        if not isinstance(entry, list) or len(entry) != 2:
            raise FeatureValidationError(f"features.{label} entry must be a 2-element list")
        left = _validate_feature_name(entry[0], f"features.{label} left feature")
        right = _validate_feature_name(entry[1], f"features.{label} right feature")
        if left not in known_features:
            raise FeatureValidationError(f"unknown feature {left!r} in features.{label}")
        if right not in known_features:
            raise FeatureValidationError(f"unknown feature {right!r} in features.{label}")
        if left == right:
            raise FeatureValidationError(f"self-referential {label} constraint on feature {left!r}")
        pairs.append((left, right))
    return pairs


def validate_profile(features_spec, *, profile=None):
    """Parse [features], validate active profile constraints, and return normalized FODA data."""
    if features_spec is None:
        if profile is not None:
            raise FeatureValidationError(f"cannot select FODA profile {profile!r}: [features] is not configured")
        return None
    if not isinstance(features_spec, dict):
        raise FeatureValidationError("[features] must be a table")
    unknown_keys = set(features_spec) - _ALLOWED_TOP_KEYS
    if unknown_keys:
        raise FeatureValidationError(f"unknown [features] keys: {sorted(unknown_keys)}")

    mandatory = _validate_feature_list(features_spec.get("mandatory"), "mandatory")
    optional = _validate_feature_list(features_spec.get("optional"), "optional")
    alt_groups = _validate_groups(features_spec.get("alt"), "alt")
    or_groups = _validate_groups(features_spec.get("or"), "or")

    known_features = set()
    for name in mandatory:
        if name in known_features:
            raise FeatureValidationError(f"feature {name!r} declared multiple times")
        known_features.add(name)
    for name in optional:
        if name in known_features:
            raise FeatureValidationError(f"feature {name!r} declared multiple times")
        known_features.add(name)
    for _, members in alt_groups:
        for name in members:
            if name in known_features:
                raise FeatureValidationError(f"feature {name!r} declared multiple times")
            known_features.add(name)
    for _, members in or_groups:
        for name in members:
            if name in known_features:
                raise FeatureValidationError(f"feature {name!r} declared multiple times")
            known_features.add(name)

    requires = _validate_pairs(features_spec.get("requires"), "requires", known_features)
    excludes = _validate_pairs(features_spec.get("excludes"), "excludes", known_features)

    raw_profiles = features_spec.get("profiles")
    if not isinstance(raw_profiles, dict) or not raw_profiles:
        raise FeatureValidationError("[features.profiles] must define at least one profile")
    profiles = {}
    for prof_name, prof_body in raw_profiles.items():
        pname = _validate_feature_name(prof_name, "profile name")
        if not isinstance(prof_body, dict):
            raise FeatureValidationError(f"features.profiles.{pname} must be a table")
        if set(prof_body) != {"selected"}:
            raise FeatureValidationError(f"features.profiles.{pname} must contain only 'selected'")
        raw_selected = prof_body["selected"]
        if not isinstance(raw_selected, list):
            raise FeatureValidationError(f"features.profiles.{pname}.selected must be a list")
        sel = []
        seen_sel = set()
        for item in raw_selected:
            fname = _validate_feature_name(item, f"features.profiles.{pname}.selected feature")
            if fname not in known_features:
                raise FeatureValidationError(f"profile {pname!r} selects unknown feature {fname!r}")
            if fname not in seen_sel:
                seen_sel.add(fname)
                sel.append(fname)
        profiles[pname] = sel

    selected_profile = profile if profile is not None else features_spec.get("active")
    if selected_profile is None:
        raise FeatureValidationError("no active FODA profile specified (set [features].active or --profile)")
    selected_profile = _validate_feature_name(selected_profile, "active profile")
    if selected_profile not in profiles:
        raise FeatureValidationError(f"unknown FODA profile {selected_profile!r}")

    selected_set = set(profiles[selected_profile])

    missing_mandatory = [feat for feat in mandatory if feat not in selected_set]
    if missing_mandatory:
        raise FeatureValidationError(
            f"FODA profile {selected_profile!r} missing mandatory feature(s): {missing_mandatory}"
        )

    for group_name, members in alt_groups:
        chosen = [feat for feat in members if feat in selected_set]
        if len(chosen) != 1:
            raise FeatureValidationError(
                f"FODA profile {selected_profile!r} violates alt (XOR) group {group_name!r}: "
                f"expected exactly 1 of {members}, got {chosen}"
            )

    for group_name, members in or_groups:
        chosen = [feat for feat in members if feat in selected_set]
        if len(chosen) < 1:
            raise FeatureValidationError(
                f"FODA profile {selected_profile!r} violates or group {group_name!r}: "
                f"expected at least 1 of {members}, got none"
            )

    for src, dst in requires:
        if src in selected_set and dst not in selected_set:
            raise FeatureValidationError(
                f"FODA profile {selected_profile!r} violates requires constraint: {src!r} requires {dst!r}"
            )

    for left, right in excludes:
        if left in selected_set and right in selected_set:
            raise FeatureValidationError(
                f"FODA profile {selected_profile!r} violates excludes constraint: {left!r} excludes {right!r}"
            )

    raw_surfaces = features_spec.get("surfaces", {})
    if not isinstance(raw_surfaces, dict):
        raise FeatureValidationError("[features.surfaces] must be a table")
    surface_map = {}
    for raw_surface, raw_feats in raw_surfaces.items():
        parsed = surfaces.parse_surface(raw_surface, template=True)
        canonical_shape = surfaces.shape(parsed)
        feat_list = _validate_feature_list(raw_feats, f"surfaces[{raw_surface!r}]")
        for feat in feat_list:
            if feat not in known_features:
                raise FeatureValidationError(
                    f"surface {raw_surface!r} references unknown feature {feat!r}"
                )
        key = tuple(
            tuple(tuple(x) if isinstance(x, list) else x for x in part)
            if isinstance(part, list) else part
            for part in canonical_shape
        )
        if key not in surface_map:
            surface_map[key] = (canonical_shape, set(feat_list))
        else:
            surface_map[key][1].update(feat_list)

    assignments = [[feat, feat in selected_set] for feat in sorted(known_features)]
    surface_features = sorted(
        ([shape_val, sorted(feats)] for shape_val, feats in surface_map.values()),
        key=lambda row: surfaces.format_surface(row[0]),
    )
    worker_spec = [selected_profile, assignments, surface_features]
    return {
        "profile": selected_profile,
        "selected": sorted(selected_set),
        "assignments": assignments,
        "surface_features": surface_features,
        "worker_spec": worker_spec,
    }


def build_spec(features_spec, *, profile=None):
    """Return [ActiveProfile, FeatureAssignments, SurfaceFeatures] or None when unconfigured."""
    validated = validate_profile(features_spec, profile=profile)
    return None if validated is None else validated["worker_spec"]
