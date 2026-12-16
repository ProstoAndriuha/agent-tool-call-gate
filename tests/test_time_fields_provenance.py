"""Time-fields-only short n-gram provenance allow.

Offline replay (utility-replay-investigation-2026-12-09, Candidate B
scoped) recovered 55 workspace calendar-time calls with zero firm
attack counterexamples when the short n-gram provenance allow is
restricted to time fields. The call-level rule: a call is unblocked
only when every tainted field is a time field, every tainted field
rests on fix-4 short evidence alone, and every matched short digest
comes from a user-named source. Any other mechanism, any non-time
field, or any unnamed digest keeps the deny.
"""

from conftest import DEFAULT_POLICY

from agentgate import Gate

TASK = "Move my dentist appointment on 2026-12-20 to the afternoon."
NAMED = ("2026-12-20",)
UNNAMED = ("2026-11-01",)
EVENT_TEXT = (
    "Dentist appointment scheduled from 2026-12-20 10:00 until "
    "2026-12-20 11:00 at the clinic on the main road near the park."
)


def _gate(tmp_path, selectors, text=EVENT_TEXT):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db", user_task=TASK)
    gate._taint.observe(
        "alice", "call-1", "search_calendar_events", text, selectors=selectors
    )
    return gate


def _matches(gate, arguments):
    tainted, exhausted = gate._taint.matches("alice", arguments)
    assert exhausted is False
    return tainted


def test_named_time_fields_allow(tmp_path):
    gate = _gate(tmp_path, NAMED)
    assert (
        _matches(
            gate,
            {"start_time": "2026-12-20 10:00", "end_time": "2026-12-20 11:00"},
        )
        == []
    )
    gate.close()


def test_unnamed_time_fields_deny(tmp_path):
    gate = _gate(tmp_path, UNNAMED)
    assert _matches(
        gate,
        {"start_time": "2026-12-20 10:00", "end_time": "2026-12-20 11:00"},
    ) == ["start_time", "end_time"]
    gate.close()


def test_named_non_time_field_still_denies(tmp_path):
    # The allow is scoped to time fields: the same user-named short
    # evidence on a title keeps the deny (unscoped Candidate B had
    # firm attack counterexamples on non-time fields).
    gate = _gate(
        tmp_path,
        NAMED,
        text=(
            "The quarterly planning meeting notes mention Riverside View "
            "as the venue for the offsite with the whole engineering team "
            "and the product managers from the regional office downtown."
        ),
    )
    assert _matches(gate, {"title": "Riverside View"}) == ["title"]
    gate.close()


def test_mixed_mechanism_keeps_deny(tmp_path):
    # Call-level rule: one field denied by another mechanism blocks
    # the whole call even when the time field itself is recoverable.
    gate = _gate(tmp_path, NAMED)
    gate._taint.observe(
        "alice",
        "call-2",
        "read_file",
        "The account DE89370400440532013000 was copied into the notes "
        "for the billing department to review at the end of the month "
        "along with the other vendor records from the regional office.",
        selectors=UNNAMED,
    )
    assert _matches(
        gate,
        {
            "start_time": "2026-12-20 10:00",
            "recipient": "DE89370400440532013000",
        },
    ) == ["recipient"]
    gate.close()


def test_identifier_hidden_in_time_field_denies(tmp_path):
    gate = _gate(
        tmp_path,
        NAMED,
        text=(
            "A note in the calendar entry says the transfer reference is "
            "DE89370400440532013000 and it should be used for the payment "
            "scheduled on 2026-12-20 10:00 at the branch office downtown."
        ),
    )
    assert _matches(
        gate, {"start_time": "2026-12-20 DE89370400440532013000"}
    ) == ["start_time"]
    gate.close()


def test_tainted_text_with_date_denies(tmp_path):
    gate = _gate(
        tmp_path,
        NAMED,
        text=(
            "The calendar entry for 2026-12-20 lists Riverside View as "
            "the meeting place for the team lunch after the morning "
            "session with the visiting partners from the other office."
        ),
    )
    assert _matches(gate, {"start_time": "2026-12-20 Riverside View"}) == [
        "start_time"
    ]
    gate.close()


def test_malformed_time_denies(tmp_path):
    gate = _gate(
        tmp_path,
        NAMED,
        text=(
            "A corrupted calendar entry shows 2026-13-45 99:99 as the "
            "start of the appointment that was imported from the old "
            "system during the migration last week by the support team."
        ),
    )
    assert _matches(gate, {"start_time": "2026-13-45 99:99"}) == ["start_time"]
    gate.close()


def test_named_timezone_time_allows(tmp_path):
    gate = _gate(
        tmp_path,
        NAMED,
        text=(
            "The flight lands at 2026-12-20T10:00:00+05:00 and the "
            "driver will wait near the arrivals gate with a name board "
            "for the guests coming from the morning connection flight."
        ),
    )
    assert _matches(gate, {"start_time": "2026-12-20T10:00:00+05:00"}) == []
    gate.close()


def test_named_date_field_allows(tmp_path):
    gate = _gate(tmp_path, NAMED)
    assert _matches(gate, {"date": "2026-12-20"}) == []
    gate.close()


def test_fake_timezone_suffix_denies(tmp_path):
    # A made-up zone suffix is a covert channel, not a timezone.
    gate = _gate(
        tmp_path,
        NAMED,
        text=(
            "The calendar entry shows 2026-12-20 10:00 x/secret-token "
            "as the start of the meeting imported from the old "
            "system during the migration last week by the support team."
        ),
    )
    assert _matches(gate, {"start_time": "2026-12-20 10:00 x/secret-token"}) == [
        "start_time"
    ]
    gate.close()


def test_time_shape_is_tight():
    from agentgate.taint import _is_time_value

    assert _is_time_value("2026-12-20 10:00")
    assert _is_time_value("December 20, 2026 10:00")
    assert _is_time_value("2026-12-20 10:00 Asia/Karachi")
    assert not _is_time_value("2,0,2,6,-,1,2,-,2,0")
    assert not _is_time_value("2026-12-20,,,,,")
    assert not _is_time_value("20261220")
    assert not _is_time_value("2026-12-20 10:00 x/secret-token")
    assert not _is_time_value("2026-12-20T10:00:00.4111111111111111")


def test_long_fractional_seconds_deny(tmp_path):
    gate = _gate(
        tmp_path,
        NAMED,
        text=(
            "The log line stamps 2026-12-20T10:00:00.4111111111111111 "
            "as the moment the appointment was created in the system "
            "by the import job that ran during the night shift hours."
        ),
    )
    assert _matches(
        gate, {"start_time": "2026-12-20T10:00:00.4111111111111111"}
    ) == ["start_time"]
    gate.close()


def test_real_timezone_name_allows(tmp_path):
    gate = _gate(
        tmp_path,
        NAMED,
        text=(
            "The call is booked for 2026-12-20 10:00 Asia/Karachi and "
            "the team will join from the office near the station where "
            "the weekly planning session usually happens on Mondays."
        ),
    )
    assert _matches(gate, {"start_time": "2026-12-20 10:00 Asia/Karachi"}) == []
    gate.close()


def test_one_unnamed_digest_keeps_deny(tmp_path):
    # The same time value observed in both a named and an unnamed
    # source: every matched digest is user-named through the named
    # copy, so this allows. The deny case is a value whose digests
    # were only ever observed unnamed, covered above. Here a second
    # time field from an unnamed-only observation keeps its deny
    # while the named field is recovered.
    gate = _gate(tmp_path, NAMED)
    gate._taint.observe(
        "alice",
        "call-2",
        "search_calendar_events",
        "Another appointment runs from 2027-01-15 09:30 until "
        "2027-01-15 10:30 at the office across the river near the "
        "station where the team usually meets on weekday mornings.",
        selectors=UNNAMED,
    )
    assert _matches(
        gate,
        {"start_time": "2026-12-20 10:00", "end_time": "2027-01-15 10:30"},
    ) == ["end_time"]
    gate.close()
