
"""Privacy-safe, count-only telemetry for DLP detection results."""

from dlp.dlp_engine import SUPPORTED_ENTITIES


KNOWN_ENTITY_TYPES = frozenset(SUPPORTED_ENTITIES)
UNKNOWN_ENTITY_TYPE = "UNKNOWN_ENTITY_TYPE"

MAX_SESSION_ID_LENGTH = 128


def _safe_session_id(session_id):
    """Return a format-validated session ID, or None."""

    if not isinstance(session_id, str):
        return None

    if not session_id or len(session_id) > MAX_SESSION_ID_LENGTH:
        return None

    if not all(char.isalnum() or char in "_-" for char in session_id):
        return None

    return session_id


def build_telemetry_record(entities_found, session_id=None):
    """Build a telemetry record containing counts only.

    Sensitive entity values, placeholders, positions, and confidence
    scores are deliberately excluded from the returned record.

    Args:
        entities_found: List of entity metadata dictionaries.
        session_id: Optional session identifier.

    Returns:
        A dictionary containing only the validated session ID,
        entity counts, and counts grouped by entity type.

    Raises:
        TypeError: If entities_found is not a list.
    """

    if not isinstance(entities_found, list):
        raise TypeError("entities_found must be a list")

    pii_counts = {}
    masked_count = 0
    unmasked_count = 0

    for entity in entities_found:
        # Only accept known entity labels.
        entity_type = (
            entity.get("entity_type")
            if isinstance(entity, dict)
            else None
        )

        if (
            not isinstance(entity_type, str)
            or entity_type not in KNOWN_ENTITY_TYPES
        ):
            entity_type = UNKNOWN_ENTITY_TYPE

        pii_counts[entity_type] = pii_counts.get(entity_type, 0) + 1

        # Only the literal boolean True counts as masked.
        if isinstance(entity, dict) and entity.get("masked") is True:
            masked_count += 1
        else:
            unmasked_count += 1

    return {
        "session_id": _safe_session_id(session_id),
        "total_entities": len(entities_found),
        "masked_count": masked_count,
        "unmasked_count": unmasked_count,
        "pii_counts": pii_counts,
    }
