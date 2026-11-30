from apps.api.incident_event_policy import active_event_transition


def test_new_active_event_creates_and_queues_investigation():
    assert active_event_transition(True, None) == ("detected", True)


def test_repeated_active_event_updates_without_resolving_or_reinvestigating():
    assert active_event_transition(False, "open") == ("updated", False)


def test_active_event_reopens_resolved_incident_and_queues_new_investigation():
    assert active_event_transition(False, "resolved") == ("reopened", True)
