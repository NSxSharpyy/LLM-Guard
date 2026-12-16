"""Admin authorization helpers for the SOC dashboard."""

from collections.abc import Collection


def normalize_admin_allowlist(values: object) -> frozenset[str]:
    """Validate and normalize the configured administrator email list."""
    if not isinstance(values, (list, tuple, set, frozenset)):
        raise TypeError("Admin email allowlist must be a collection.")

    if not values:
        raise ValueError("Admin email allowlist cannot be empty.")

    if any(not isinstance(email, str) or not email.strip() for email in values):
        raise ValueError("Admin email entries must be non-empty strings.")

    return frozenset(email.strip().casefold() for email in values)


def is_authorized_admin(
    email: object,
    email_verified: object,
    allowlist: Collection[str],
) -> bool:
    """Allow only verified identities explicitly present in the allowlist."""
    return (
        email_verified is True
        and isinstance(email, str)
        and bool(email.strip())
        and email.strip().casefold() in allowlist
    )
