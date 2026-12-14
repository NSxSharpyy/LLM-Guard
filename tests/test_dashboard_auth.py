"""Tests for SOC dashboard administrator authorization."""

import pytest

from dashboard.auth import is_authorized_admin, normalize_admin_allowlist


def test_normalizes_admin_emails():
    result = normalize_admin_allowlist(
        [" Admin@example.com ", "SECURITY@example.com"]
    )

    assert result == frozenset({
        "admin@example.com",
        "security@example.com",
    })


def test_authorizes_verified_admin_case_insensitively():
    allowlist = normalize_admin_allowlist(["admin@example.com"])

    assert is_authorized_admin(
        " ADMIN@EXAMPLE.COM ",
        True,
        allowlist,
    )


def test_rejects_email_not_in_allowlist():
    allowlist = normalize_admin_allowlist(["admin@example.com"])

    assert not is_authorized_admin(
        "other@example.com",
        True,
        allowlist,
    )


@pytest.mark.parametrize("verified", [False, None, "true", 1])
def test_rejects_unverified_or_non_boolean_identity(verified):
    allowlist = normalize_admin_allowlist(["admin@example.com"])

    assert not is_authorized_admin(
        "admin@example.com",
        verified,
        allowlist,
    )


@pytest.mark.parametrize("email", [None, "", "   ", 123])
def test_rejects_invalid_email(email):
    allowlist = normalize_admin_allowlist(["admin@example.com"])

    assert not is_authorized_admin(email, True, allowlist)


@pytest.mark.parametrize("values", [None, "admin@example.com", [], [""], [None]])
def test_rejects_invalid_allowlist(values):
    with pytest.raises((TypeError, ValueError)):
        normalize_admin_allowlist(values)
