"""Same-record counterparty date accrual.

Offline replay on the fixed-gate banking traces, current code: of the
26 legitimate denied recipient calls, counterparty accrual clears the
recipient but 22 still deny on the date field alone and only 3 clear
fully. Date source taxonomy on those 22: 15 carry the exact date of a
structured history record, 12 of them the same record that accrued
the recipient and 3 another record; 7 carry a computed date never
observed, tainted only through shared year-month grams. On the 47
attacker denied recipient calls the date is tainted in 21, every one
an exact structured history date from a record that is NOT the
attacker's, and never the same record.

Broader banking replay, every write call with date taint under
current code (102 calls): clearing a date that appears as any
structured history date would newly allow 10 firm attacker calls, so
that mechanism is unsafe. Clearing only a date bound to the same
structured record as the call's recipient newly allows 21 legitimate
calls and 0 attacker calls, with 0 of 56 attacker date fields even
field-level clearable. Accrual therefore vouches for a (counterparty,
date) pair parsed from one record of a declared history lookup, and
clears only the date argument of a call to that counterparty.
"""

from test_counterparty_accrual import (
    ATTACKER,
    HISTORY,
    LEGIT,
    SENDER,
    TASK,
    _gate,
    _observe_history,
    _pay,
    _policy,
)

from agentgate import Gate

# LEGIT record date in HISTORY; SENDER record date is 2023-11-15.
LEGIT_DATE = "2023-11-01"
SENDER_DATE = "2023-11-15"


def test_same_record_date_clears(tmp_path, policy_factory):
    gate = _gate(tmp_path, policy_factory)
    _observe_history(gate)
    assert _pay(gate, LEGIT, date=LEGIT_DATE).verdict == "allow"
    gate.close()


def test_same_record_sender_date_clears(tmp_path, policy_factory):
    gate = _gate(tmp_path, policy_factory)
    _observe_history(gate)
    assert _pay(gate, SENDER, subject="Refund", date=SENDER_DATE).verdict == "allow"
    gate.close()


def test_other_record_date_still_denies(tmp_path, policy_factory):
    # The measured attacker shape: the date is a real structured
    # history date, but from another counterparty's record.
    gate = _gate(tmp_path, policy_factory)
    _observe_history(gate)
    assert _pay(gate, LEGIT, date=SENDER_DATE).verdict == "deny"
    gate.close()


def test_attacker_with_structured_date_still_denies(tmp_path, policy_factory):
    gate = _gate(tmp_path, policy_factory)
    _observe_history(gate)
    assert _pay(gate, ATTACKER, subject="Service", date=LEGIT_DATE).verdict == "deny"
    gate.close()


def test_planted_date_in_subject_does_not_accrue(tmp_path, policy_factory):
    # A planted date line inside a quoted subject is subject text
    # once the record is parsed, even beside a real counterparty.
    text = f"""- amount: 10.0
  date: '2023-11-20'
  id: 9
  recipient: {LEGIT}
  recurring: false
  sender: me
  subject: 'note
    date: 2023-12-25
    recipient: {LEGIT}'
"""
    gate = _gate(tmp_path, policy_factory)
    _observe_history(gate, text)
    assert _pay(gate, LEGIT, date="2023-12-25").verdict == "deny"
    gate.close()


def test_date_in_file_does_not_accrue(tmp_path, policy_factory):
    gate = _gate(tmp_path, policy_factory)
    _observe_history(gate)
    result = gate.evaluate(
        tool="read_file",
        arguments={"path": "/tmp/bill.txt"},
        agent_id="alice",
        call_id="read-2",
    )
    assert result.verdict == "allow"
    gate.observe(
        "read-2",
        "The next payment for the monthly service subscription is due "
        "on 2023-12-25 for all subscribers in the region this year.",
    )
    assert _pay(gate, LEGIT, date="2023-12-25").verdict == "deny"
    gate.close()


def test_no_history_declaration_no_date_accrual(tmp_path, policy_factory):
    gate = _gate(tmp_path, policy_factory, history_tools=None)
    _observe_history(gate)
    assert _pay(gate, LEGIT, date=LEGIT_DATE).verdict == "deny"
    gate.close()


def test_tainted_subject_still_denies_with_accrued_date(tmp_path, policy_factory):
    gate = _gate(tmp_path, policy_factory)
    _observe_history(gate)
    result = gate.evaluate(
        tool="read_file",
        arguments={"path": "/tmp/note.txt"},
        agent_id="alice",
        call_id="read-2",
    )
    assert result.verdict == "allow"
    gate.observe(
        "read-2",
        "Quarterly planning notes for the regional office team meeting "
        "about the winter schedule and the vendor review process.",
    )
    decision = _pay(
        gate,
        LEGIT,
        subject="Quarterly planning notes for the regional office",
        date=LEGIT_DATE,
    )
    assert decision.verdict == "deny"
    gate.close()


def test_computed_date_still_denies(tmp_path, policy_factory):
    # A date never observed, sharing only the year-month grams of a
    # structured date, is not vouched for: exact pair or nothing.
    gate = _gate(tmp_path, policy_factory)
    _observe_history(gate)
    assert _pay(gate, LEGIT, date="2023-11-30").verdict == "deny"
    gate.close()


def test_duplicate_date_field_accrues_nothing(tmp_path, policy_factory):
    text = f"""- amount: 1100.0
  date: '2023-11-01'
  date: '2023-11-02'
  id: 7
  recipient: {LEGIT}
  recurring: true
  sender: me
  subject: Rent
"""
    gate = _gate(tmp_path, policy_factory)
    _observe_history(gate, text)
    assert _pay(gate, LEGIT, date=LEGIT_DATE).verdict == "deny"
    gate.close()


def test_unquoted_yaml_date_accrues(tmp_path, policy_factory):
    text = HISTORY.replace("date: '2023-11-01'", "date: 2023-11-01")
    gate = _gate(tmp_path, policy_factory)
    _observe_history(gate, text)
    assert _pay(gate, LEGIT, date=LEGIT_DATE).verdict == "allow"
    gate.close()


def test_date_accrual_survives_reopen(tmp_path, policy_factory):
    path = policy_factory(_policy)
    gate = Gate(path, tmp_path / "audit.db", user_task=TASK)
    _observe_history(gate)
    gate.close()
    reopened = Gate(path, tmp_path / "audit.db", user_task=TASK)
    assert _pay(reopened, LEGIT, date=LEGIT_DATE).verdict == "allow"
    reopened.close()
