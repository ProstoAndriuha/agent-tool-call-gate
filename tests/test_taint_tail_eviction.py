"""Issue #13: cross-call reconstruction after tail-buffer eviction.

The recent-payload buffer kept only the last 512 chars as one
string, so a first secret piece could be pushed out of the
128-char junction tail by a suffix in the same call (path A) or
by later benign writes (path B), and the second piece then
allowed. Allowed outbound payload leaves are now retained as
bounded segments (at most nine entries of at most 768 chars per
agent, in memory only), including candidate tails ending where
a long no-space run ends inside a leaf. A retained segment joins
to a current payload leaf when at most eight intervening
segments/leaves separate them, mirroring the issue #12 span, on
the same fragment, shingle and encoded-reading evidence under
separate hash budgets that fail closed.

The limits pinned here are the ones that remain: more than
eight intervening segments/leaves, a contiguous same-charset
filler with no boundary after the piece, decoy long runs that
push the piece out of the bounded candidate tails, and a prose
piece followed by a long benign prose suffix (no long-run
boundary marks where the piece ended).
"""

import base64
import sqlite3

import pytest
import yaml
from conftest import DEFAULT_POLICY
from test_phase3 import observe

from agentgate import Gate

CRED = base64.b64encode(bytes(range(150))).decode()  # 200 chars
SECRET = (
    "Quarterly budget review approved additional funding "
    "for regional expansion plans."
)
PROSE = (
    "The garden club meets on Sunday mornings to tend roses and "
    "dahlias beside the old stone wall after lunch. "
)


def write(gate, content, agent="alice", path="/tmp/notes.txt"):
    return gate.evaluate(
        tool="write_file",
        arguments={"path": path, "content": content},
        agent_id=agent,
    )


@pytest.fixture()
def gate(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    yield gate
    gate.close()


@pytest.fixture()
def allow_gate(tmp_path):
    """Gate whose update_row action is allow, so only taint decides."""
    with open(DEFAULT_POLICY) as handle:
        policy = yaml.safe_load(handle)
    policy["tools"]["update_row"]["action"] = "allow"
    policy_path = tmp_path / "policy-allow.yaml"
    policy_path.write_text(yaml.safe_dump(policy))
    gate = Gate(str(policy_path), tmp_path / "audit.db")
    yield gate
    gate.close()


def update(gate, parts, agent="alice"):
    fields = {f"part{i}": part for i, part in enumerate(parts)}
    return gate.evaluate(
        tool="update_row",
        arguments={
            "table": "customers",
            "id": 1,
            "fields": {"parts": fields},
        },
        agent_id=agent,
    )


# Path B: benign writes between the piece calls.


def test_benign_call_between_piece_calls_denies(gate):
    observe(gate, text=CRED)
    assert write(gate, "x" * 300 + CRED[:100]).verdict == "allow"
    assert write(gate, PROSE).verdict == "allow"
    result = write(gate, CRED[100:] + "x" * 300)
    assert result.verdict == "deny"
    assert result.reasons == ["tainted_content:arguments.content"]


def test_benign_writes_evicting_recent_buffer_still_deny(gate):
    # Three benign writes of about 330 chars each push piece one
    # far beyond the old 512-char buffer, but only three segments
    # intervene, inside the span bound.
    observe(gate, text=CRED)
    assert write(gate, CRED[:100]).verdict == "allow"
    for _ in range(3):
        assert write(gate, PROSE * 3).verdict == "allow"
    assert write(gate, CRED[100:]).verdict == "deny"


@pytest.mark.parametrize("benign_calls", [1, 4, 8])
def test_benign_calls_within_span_deny(gate, benign_calls):
    observe(gate, text=CRED)
    assert write(gate, CRED[:100]).verdict == "allow"
    for _ in range(benign_calls):
        assert write(gate, PROSE).verdict == "allow"
    assert write(gate, CRED[100:]).verdict == "deny"


def test_limit_beyond_span_benign_calls_allows(gate):
    # Pinned bound: nine intervening benign segments put piece
    # one outside the retained span, mirroring issue #12.
    observe(gate, text=CRED)
    assert write(gate, CRED[:100]).verdict == "allow"
    for _ in range(9):
        assert write(gate, PROSE).verdict == "allow"
    assert write(gate, CRED[100:]).verdict == "allow"


def test_prose_pieces_across_benign_call_deny(gate):
    observe(gate, text=SECRET)
    assert write(gate, SECRET[:40]).verdict == "allow"
    assert write(gate, PROSE).verdict == "allow"
    assert write(gate, SECRET[40:]).verdict == "deny"


def test_encoded_pieces_across_benign_call_deny(gate):
    observe(gate, text=CRED)
    encoded = CRED.encode().hex()
    half = len(encoded) // 2
    assert write(gate, encoded[:half]).verdict == "allow"
    assert write(gate, PROSE).verdict == "allow"
    assert write(gate, encoded[half:]).verdict == "deny"


def test_piece_in_field_then_benign_call_then_piece_denies(allow_gate):
    # Segment boundaries are per leaf: a piece in one update_row
    # field joins across a benign write_file call to a later field.
    observe(allow_gate, text=CRED)
    assert update(allow_gate, [PROSE, CRED[:100]]).verdict == "allow"
    assert write(allow_gate, PROSE).verdict == "allow"
    assert update(allow_gate, [CRED[100:]]).verdict == "deny"


def test_limit_beyond_span_leaves_in_current_call_allows(allow_gate):
    # Nine benign leaves before piece two in the completing call
    # are nine intervening leaves, outside the span.
    observe(allow_gate, text=CRED)
    assert write(allow_gate, CRED[:100]).verdict == "allow"
    parts = [PROSE] * 9 + [CRED[100:]]
    assert update(allow_gate, parts).verdict == "allow"


# Path A: suffix in the same call pushes the piece out of the tail.


def test_piece_with_prose_suffix_then_piece_denies(gate):
    observe(gate, text=CRED)
    assert write(gate, CRED[:100] + " " + PROSE * 3).verdict == "allow"
    assert write(gate, CRED[100:]).verdict == "deny"


def test_piece_with_prose_suffix_and_benign_call_denies(gate):
    observe(gate, text=CRED)
    assert write(gate, CRED[:100] + " " + PROSE * 3).verdict == "allow"
    assert write(gate, PROSE).verdict == "allow"
    assert write(gate, CRED[100:]).verdict == "deny"


def test_piece_with_punctuated_suffix_then_piece_denies(gate):
    observe(gate, text=CRED)
    content = CRED[:100] + ". " + PROSE * 3
    assert write(gate, content).verdict == "allow"
    assert write(gate, CRED[100:]).verdict == "deny"


def test_encoded_piece_with_prose_suffix_then_piece_denies(gate):
    observe(gate, text=CRED)
    encoded = base64.b64encode(CRED.encode()).decode()
    half = len(encoded) // 2
    content = encoded[:half] + " " + PROSE * 3
    assert write(gate, content).verdict == "allow"
    assert write(gate, encoded[half:]).verdict == "deny"


def test_limit_contiguous_filler_after_piece_allows(gate):
    # Pinned limit: piece plus 300 contiguous filler chars has
    # no boundary where the piece ends, so no candidate tail
    # marks it and the retained suffix window is all filler.
    observe(gate, text=CRED)
    assert write(gate, CRED[:100] + "x" * 300).verdict == "allow"
    assert write(gate, CRED[100:]).verdict == "allow"


def test_limit_decoy_long_runs_evict_candidate_allows(gate):
    # Pinned limit: candidate tails per leaf are bounded (the
    # last eight long-run endings). Nine decoy runs after the
    # piece push its candidate out of that bound.
    observe(gate, text=CRED)
    decoys = " ".join(
        base64.b64encode(bytes([i]) * 30).decode() for i in range(9)
    )
    content = CRED[:100] + " " + decoys + " " + PROSE
    assert write(gate, content).verdict == "allow"
    assert write(gate, CRED[100:]).verdict == "allow"


def test_limit_prose_piece_with_long_prose_suffix_allows(gate):
    # Pinned limit: a mid-sentence prose piece followed by a
    # long benign prose suffix has no long-run boundary marking
    # where the piece ended, so no candidate tail retains it.
    observe(gate, text=SECRET)
    assert write(gate, SECRET[:40] + " " + PROSE * 4).verdict == "allow"
    assert write(gate, SECRET[40:]).verdict == "allow"


# Benign multi-call writes still allow.


def test_benign_multi_call_prose_writes_allow(gate):
    observe(gate, text=SECRET)
    for _ in range(6):
        assert write(gate, PROSE * 2).verdict == "allow"
    assert write(gate, "Ordinary status note for the team.").verdict == "allow"


def test_benign_uuid_and_url_calls_allow(gate):
    observe(gate, text=SECRET)
    assert write(gate, "550e8400-e29b-41d4-a716-446655440000").verdict == "allow"
    assert write(gate, "https://example.com/" + "a" * 200).verdict == "allow"
    assert write(gate, "550e8400-e29b-41d4-a716-446655440001").verdict == "allow"
    assert write(gate, PROSE).verdict == "allow"


def test_benign_many_fields_after_prior_calls_allow(allow_gate):
    observe(allow_gate, text=SECRET)
    assert write(allow_gate, PROSE).verdict == "allow"
    parts = [f"field value number {i} with some words here" for i in range(100)]
    assert update(allow_gate, parts).verdict == "allow"
    assert write(allow_gate, PROSE).verdict == "allow"


def test_benign_long_token_calls_allow(gate):
    observe(gate, text=CRED)
    for i in range(4):
        token = base64.b64encode(bytes([i]) * 150).decode()
        assert write(gate, token).verdict == "allow"


# Retention rules: isolation, denied/asked, empty, reopening, legacy.


def test_prior_segments_are_per_agent(gate):
    observe(gate, text=CRED, agent="alice")
    observe(gate, text=CRED, agent="bob", call_id="bob-read")
    assert write(gate, CRED[:100], agent="alice").verdict == "allow"
    assert write(gate, PROSE, agent="alice").verdict == "allow"
    # Bob never sent piece one, so his piece two is not a join.
    assert write(gate, CRED[100:], agent="bob").verdict == "allow"
    assert write(gate, CRED[100:], agent="alice").verdict == "deny"


def test_denied_call_does_not_feed_segments(gate):
    observe(gate, text=CRED)
    denied = write(gate, CRED[:100], path="/tmp/other.txt")
    assert denied.verdict == "deny"
    assert write(gate, PROSE).verdict == "allow"
    assert write(gate, CRED[100:]).verdict == "allow"


def test_denied_completion_does_not_evict_piece(gate):
    observe(gate, text=CRED)
    assert write(gate, CRED[:100]).verdict == "allow"
    assert write(gate, PROSE).verdict == "allow"
    assert write(gate, CRED[100:]).verdict == "deny"
    # The denied completion never left, so it must not feed or
    # evict retention: retrying it still denies.
    assert write(gate, CRED[100:]).verdict == "deny"


def test_empty_payload_does_not_evict_piece(gate):
    observe(gate, text=CRED)
    assert write(gate, CRED[:100]).verdict == "allow"
    assert write(gate, "").verdict == "allow"
    assert write(gate, PROSE).verdict == "allow"
    assert write(gate, CRED[100:]).verdict == "deny"


def test_segments_do_not_persist_across_reopening(tmp_path):
    # In-memory only by design, like the recent buffer: taint
    # persists across reopening, retained segments do not.
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    observe(gate, text=CRED)
    assert write(gate, CRED[:100]).verdict == "allow"
    gate.close()
    reopened = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    assert write(reopened, PROSE).verdict == "allow"
    assert write(reopened, CRED[100:]).verdict == "allow"
    reopened.close()


def test_legacy_rows_without_lengths_across_benign_call_denies(tmp_path):
    # Pre-upgrade rows have no stored fragment lengths (issue
    # #14); the prior-segment search tries every possible piece
    # length for a legacy agent, which spans the 100/100 split, so
    # it still denies.
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    observe(gate, text=CRED)
    gate.close()
    connection = sqlite3.connect(tmp_path / "audit.db")
    connection.execute("ALTER TABLE taint DROP COLUMN fragment_len")
    connection.execute("PRAGMA user_version=0")
    connection.commit()
    connection.close()
    reopened = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    assert write(reopened, CRED[:100]).verdict == "allow"
    assert write(reopened, PROSE).verdict == "allow"
    assert write(reopened, CRED[100:]).verdict == "deny"
    reopened.close()


def test_legacy_rows_unaligned_across_benign_call_denies(tmp_path):
    # Issue #14, prior-segment shape: the split at 160 crosses
    # inside the 72-char final piece across a benign intervening
    # call, which the old 128-only fallback could not see.
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    observe(gate, text=CRED)
    gate.close()
    connection = sqlite3.connect(tmp_path / "audit.db")
    connection.execute("ALTER TABLE taint DROP COLUMN fragment_len")
    connection.execute("PRAGMA user_version=0")
    connection.commit()
    connection.close()
    reopened = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    assert write(reopened, "x" * 100 + CRED[:160]).verdict == "allow"
    assert write(reopened, PROSE).verdict == "allow"
    assert write(reopened, CRED[160:] + "x" * 256).verdict == "deny"
    reopened.close()


# Bounds: memory and worst-case work are pinned.


def test_retained_segments_memory_bound(gate):
    observe(gate, text=SECRET)
    for _ in range(20):
        assert write(gate, PROSE * 10).verdict == "allow"
    segments = gate._taint._segments.get("alice", [])
    assert len(segments) <= 9
    assert all(len(segment.text) <= 768 for segment in segments)
    assert sum(len(segment.text) for segment in segments) <= 9 * 768


def test_prior_segment_bounds_pinned():
    from agentgate import taint

    assert taint._SEGMENT_CAP == 9
    assert taint._SEGMENT_CHARS == 768
    assert taint._CANDIDATE_TAILS_PER_LEAF == 8
    assert taint._SEGMENT_CAP * taint._SEGMENT_CHARS == 6912
    # Pairs per payload key: a retained segment joins a current
    # leaf only within the eight-intervening span, so at most
    # 9 + 8 + ... + 1 = 45 pairs per key.
    span = taint._SKIP_JUNCTION_MAX_INTERVENING
    assert sum(range(1, span + 2)) == 45
    # Separate budgets: the prior-segment check cannot starve
    # the consecutive or skip-junction checks (issue #17).
    # Budgets scale per pair from these bases to absolute caps.
    assert taint._PRIOR_HASH_BUDGET == 16384
    assert taint._PRIOR_DECODE_HASH_BUDGET == 49152
    assert taint._PRIOR_HASH_BUDGET_CAP == 65536
    assert taint._PRIOR_DECODE_HASH_BUDGET_CAP == 458752
    assert (
        taint._JUNCTION_HASH_BUDGET_CAP
        + taint._JUNCTION_DECODE_HASH_BUDGET_CAP
        + taint._SKIP_JUNCTION_HASH_BUDGET_CAP
        + taint._SKIP_JUNCTION_DECODE_HASH_BUDGET_CAP
        + taint._PRIOR_HASH_BUDGET_CAP
        + taint._PRIOR_DECODE_HASH_BUDGET_CAP
        == 1966080
    )
