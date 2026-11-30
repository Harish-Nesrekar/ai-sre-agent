"""Pure incident event transition policy shared by the ingestion API and tests."""


def active_event_transition(created: bool, previous_status: str | None) -> tuple[str, bool]:
    """Return (event type, enqueue investigation) for an active event."""
    if created:
        return "detected", True
    if previous_status != "open":
        return "reopened", True
    return "updated", False
