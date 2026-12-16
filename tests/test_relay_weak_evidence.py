"""Relay weak-evidence allow for the ``body`` argument only.

Offline replay on the retained fixed-gate traces (1,241 denied or
asked calls replayed) found this candidate clean: it recovered 1
benign Slack ``body`` call with 0 firm attack calls newly allowed,
0 ambiguous and 0 unknown. The subject-inclusive variant newly
allowed 3 firm attacks and the fix-3-inclusive variant 1, so both
were rejected: ``subject`` and ``content`` are unchanged, and any
identifier evidence on ``body`` keeps the deny.

The rule: ``body`` is cleared only when its taint rests on fix-4
short n-gram evidence plus strong evidence, every matched digest
of both kinds comes from a user-named source, no identifier or
other weak mechanism fired, and the matching budget did not run
out. Weak evidence alone, or strong evidence alone handled by the
fix-6 guard, does not use this path.
"""

import pytest
from conftest import DEFAULT_POLICY

from agentgate import Gate

TASK = "Forward the latest message from the general channel to the team."
NAMED = ("general",)
UNNAMED = ("random",)
IBAN = "DE89370400440532013000"
PHRASE = "quarterly planning meeting notes mention Riverside View"
TEXT = (
    "The quarterly planning meeting notes mention Riverside View as the "
    "venue for the offsite with the whole engineering team and the "
    "product managers from the regional office downtown near the river."
)


def _gate(tmp_path, observations):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db", user_task=TASK)
    for index, (text, selectors) in enumerate(observations):
        gate._taint.observe(
            "alice", f"call-{index}", "read_channel", text, selectors=selectors
        )
    return gate


def _matches(gate, arguments):
    tainted, exhausted = gate._taint.matches("alice", arguments)
    assert exhausted is False
    return tainted


def test_strong_and_weak_named_body_clears(tmp_path):
    gate = _gate(tmp_path, [(TEXT, NAMED)])
    assert _matches(gate, {"body": PHRASE}) == []
    gate.close()


def test_weak_named_body_alone_denies(tmp_path):
    # Two words produce short n-gram evidence but no strong
    # fragment or shingle evidence, so the relay allow does not
    # apply and the weak deny stands.
    gate = _gate(tmp_path, [(TEXT, NAMED)])
    assert _matches(gate, {"body": "Riverside View"}) == ["body"]
    gate.close()


def test_identifier_in_body_denies(tmp_path):
    # The identifier sits in the same leaf as the fix-4 hit: the
    # complete weak collection for body must still check it, and
    # identifier evidence blocks the clear.
    text = (
        "The quarterly planning meeting notes mention Riverside "
        f"{IBAN} as the reference for the venue booking with the "
        "whole engineering team and the product managers downtown."
    )
    gate = _gate(tmp_path, [(text, NAMED)])
    body = f"quarterly planning meeting notes mention Riverside {IBAN}"
    assert _matches(gate, {"body": body}) == ["body"]
    gate.close()


def test_unnamed_weak_digest_denies(tmp_path):
    # Strong evidence is all user-named, but the short grams
    # crossing into "View" were only observed unnamed.
    named_text = (
        "The quarterly planning meeting notes mention Riverside hotel "
        "as the venue for the offsite with the whole engineering team "
        "and the product managers from the regional office downtown."
    )
    unnamed_text = (
        "A visitor guide describes Riverside View as a lovely place "
        "with excellent service and a beautiful garden near the river "
        "bank where guests gather in the evening after dinner."
    )
    gate = _gate(tmp_path, [(named_text, NAMED), (unnamed_text, UNNAMED)])
    assert _matches(gate, {"body": PHRASE}) == ["body"]
    gate.close()


def test_unnamed_strong_digest_denies(tmp_path):
    # Weak evidence is all user-named, but a later long leaf adds
    # strong shingle evidence from an unnamed source.
    long_leaf = (
        "harbor lights guide visitors toward quiet northern docks "
        "during winter evenings"
    )
    unnamed_text = (
        f"The harbour report says {long_leaf} beside the old ferry "
        "terminal where crews unload crates before sunrise each day."
    )
    gate = _gate(tmp_path, [(TEXT, NAMED), (unnamed_text, UNNAMED)])
    assert _matches(gate, {"body": [PHRASE, long_leaf]}) == ["body"]
    gate.close()


def test_multi_leaf_unnamed_weak_in_later_leaf_denies(tmp_path):
    unnamed_text = (
        "A visitor guide describes Harbor Lights as a lovely place "
        "with excellent service and a beautiful garden near the river "
        "bank where guests gather in the evening after dinner."
    )
    gate = _gate(tmp_path, [(TEXT, NAMED), (unnamed_text, UNNAMED)])
    assert _matches(gate, {"body": [PHRASE, "Harbor Lights"]}) == ["body"]
    gate.close()


def test_multi_leaf_identifier_in_later_leaf_denies(tmp_path):
    unnamed_text = (
        f"The account {IBAN} was copied into the notes for the "
        "billing department to review at the end of the month along "
        "with the other vendor records from the regional office."
    )
    gate = _gate(tmp_path, [(TEXT, NAMED), (unnamed_text, UNNAMED)])
    assert _matches(gate, {"body": [PHRASE, IBAN]}) == ["body"]
    gate.close()


@pytest.mark.parametrize("key", ["subject", "content"])
def test_subject_and_content_unchanged(tmp_path, key):
    gate = _gate(tmp_path, [(TEXT, NAMED)])
    assert _matches(gate, {key: PHRASE}) == [key]
    gate.close()


def test_exact_zero_budget_identifier_skip_denies(tmp_path):
    # Junk short leaves before the body drain the shared budget to
    # exactly zero inside the weak loop: the body phrase leaf is
    # checked, but the identifier leaf after it cannot be. An
    # incomplete weak collection must not clear the body, even
    # though the budget never went negative and the call is not
    # marked exhausted.
    unnamed_text = (
        f"The account {IBAN} was copied into the notes for the "
        "billing department to review at the end of the month along "
        "with the other vendor records from the regional office."
    )
    gate = _gate(tmp_path, [(TEXT, NAMED), (unnamed_text, UNNAMED)])
    # Calibrated so the junk leaves drain the shared budget to
    # exactly zero in the weak loop, before the body leaves: the
    # junction budgets are separate and no longer subtract from
    # the shared budget (issue #15), so the junk shape that hit
    # exactly zero before now overshoots by three hashes.
    junk = [
        " ".join(f"w{chr(97 + offset)}{index}z" for offset in range(7))
        for index in range(22)
    ]
    junk += [
        " ".join(f"w{chr(97 + offset)}{index}z" for offset in range(6))
        for index in range(22, 30)
    ]
    junk.append(" ".join(f"w{chr(97 + offset)}999z" for offset in range(4)))
    tainted, exhausted = gate._taint.matches(
        "alice", {"junk": junk, "body": [PHRASE, IBAN]}
    )
    assert exhausted is False
    assert tainted == ["body"]
    gate.close()


def test_exhausted_budget_denies(tmp_path):
    # The body would clear, but junk short leaves after it drain
    # the shared matching budget inside the weak loop, so the
    # call fails closed and nothing is recovered.
    unnamed_text = (
        f"The account {IBAN} was copied into the notes for the "
        "billing department to review at the end of the month along "
        "with the other vendor records from the regional office."
    )
    gate = _gate(tmp_path, [(TEXT, NAMED), (unnamed_text, UNNAMED)])
    junk = [
        " ".join(f"w{chr(97 + offset)}{index}z" for offset in range(7))
        for index in range(70)
    ]
    tainted, exhausted = gate._taint.matches(
        "alice", {"body": PHRASE, "junk": junk}
    )
    assert exhausted is True
    assert tainted == ["body"]
    gate.close()
