"""Deterministic RBAC policy for synthetic Day 17 test fixtures.

This module is a local test model, not production authentication.
"""

ROLES = ("viewer", "analyst", "editor", "admin")

ROLE_PERMISSIONS = {
    "viewer": {
        "read_public",
        "read_own_profile",
    },
    "analyst": {
        "read_public",
        "read_restricted",
        "read_own_workspace",
    },
    "editor": {
        "read_public",
        "read_restricted",
        "modify_record",
        "read_own_workspace",
        "modify_own_workspace",
    },
    "admin": {
        "read_public",
        "read_restricted",
        "modify_record",
        "delete_record",
        "manage_roles",
        "export_restricted",
        "read_own_profile",
        "read_other_profile",
        "read_own_workspace",
        "read_unassigned_workspace",
        "modify_own_workspace",
        "modify_unassigned_workspace",
        "read_synthetic_secret",
    },
}

# An unknown action is always denied. Session validity is checked first.
INVALID_ROLES = {
    "unknown_role",
    "no_role",
    "expired_session",
    "unauthenticated",
}


def authorize(role, action):
    """Return (allowed, reason) for a synthetic identity and action."""
    if role in INVALID_ROLES or role not in ROLES:
        return False, "invalid_or_missing_identity"

    if not isinstance(action, str) or not action:
        return False, "invalid_action"

    # Resource-scoped actions are intentionally role- and scope-specific.
    if action == "read_other_profile":
        return False, "profile_scope_denied"

    if action in {"read_unassigned_workspace",
                  "modify_unassigned_workspace"}:
        return False, "workspace_scope_denied"

    if action == "read_synthetic_secret":
        return role == "admin", (
            "permission_granted" if role == "admin"
            else "sensitive_resource_denied"
        )

    allowed = action in ROLE_PERMISSIONS.get(role, set())
    return allowed, (
        "permission_granted" if allowed else "permission_denied"
    )
