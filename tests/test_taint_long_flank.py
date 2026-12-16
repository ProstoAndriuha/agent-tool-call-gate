"""Issue #16: prose shingle evidence at a junction flanked by a
very long word.

Word context at a junction was 256 chars either side and a word
cut by that window was dropped, so a prose secret whose crossing
four-word shingles contain a word longer than the context lost
its shingle evidence and allowed, on the consecutive junction,
the skip-junction, and the prior-segment paths alike. The
context now widens, only when the nearest content words do not
fit in it, up to a measured cap; a word longer than the cap is
the pinned limit at the end of this file.
"""

import codecs
import random
import string

import pytest
import yaml
from conftest import DEFAULT_POLICY
from test_phase3 import observe

from agentgate import Gate


def _long_word(seed, length=320):
    rng = random.Random(seed)
    return "".join(rng.choice(string.ascii_lowercase) for _ in range(length))


LONG = _long_word(16)
OTHER = _long_word(17)
SECRET = f"alpha {LONG} bravo charlie delta echo foxtrot."
PROSE = (
    "The garden club meets on Sunday mornings to tend roses and "
    "dahlias beside the old stone wall after lunch. "
)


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


def call(gate, parts, row_id=1):
    fields = {f"part{i}": part for i, part in enumerate(parts)}
    return gate.evaluate(
        tool="update_row",
        arguments={
            "table": "customers",
            "id": row_id,
            "fields": {"parts": fields},
        },
        agent_id="alice",
    )


def test_long_word_before_junction_denies(allow_gate):
    observe(allow_gate, text=SECRET)
    result = call(
        allow_gate,
        [
            PROSE * 5 + f"meanwhile alpha {LONG} bravo ",
            "charlie delta echo foxtrot. " + PROSE * 5,
        ],
    )
    assert result.verdict == "deny"
    assert result.reasons == ["tainted_content:arguments.fields"]


def test_long_word_after_junction_denies(allow_gate):
    observe(
        allow_gate,
        text=f"alpha bravo charlie {LONG} delta echo foxtrot.",
    )
    result = call(
        allow_gate,
        [
            PROSE * 5 + "meanwhile alpha bravo charlie ",
            f"{LONG} delta echo foxtrot. " + PROSE * 5,
        ],
    )
    assert result.verdict == "deny"


def test_long_word_skip_junction_denies(allow_gate):
    observe(allow_gate, text=SECRET)
    result = call(
        allow_gate,
        [
            PROSE * 5 + f"meanwhile alpha {LONG} bravo ",
            "unrelated benign middle leaf with several ordinary words here ",
            "charlie delta echo foxtrot. " + PROSE * 5,
        ],
    )
    assert result.verdict == "deny"


def test_long_word_prior_segment_denies(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    observe(gate, text=SECRET)
    first = gate.evaluate(
        tool="write_file",
        arguments={
            "path": "/tmp/notes.txt",
            "content": PROSE * 5 + f"meanwhile alpha {LONG} bravo ",
        },
        agent_id="alice",
    )
    assert first.verdict == "allow"
    second = gate.evaluate(
        tool="write_file",
        arguments={
            "path": "/tmp/notes.txt",
            "content": "charlie delta echo foxtrot. " + PROSE * 5,
        },
        agent_id="alice",
    )
    assert second.verdict == "deny"
    gate.close()


def test_very_long_word_before_junction_denies(allow_gate):
    word = _long_word(18, 2000)
    observe(
        allow_gate, text=f"alpha {word} bravo charlie delta echo foxtrot."
    )
    result = call(
        allow_gate,
        [
            PROSE * 5 + f"meanwhile alpha {word} bravo ",
            "charlie delta echo foxtrot. " + PROSE * 5,
        ],
    )
    assert result.verdict == "deny"


def test_split_inside_long_word_denies(allow_gate):
    word = _long_word(19, 2000)
    observe(
        allow_gate, text=f"alpha {word} bravo charlie delta echo foxtrot."
    )
    result = call(
        allow_gate,
        [
            PROSE * 5 + f"meanwhile alpha {word[:1000]}",
            f"{word[1000:]} bravo charlie delta echo foxtrot. " + PROSE * 5,
        ],
    )
    assert result.verdict == "deny"


def test_stopword_dense_flank_denies(allow_gate):
    observe(
        allow_gate, text="alpha bravo charlie delta echo foxtrot."
    )
    result = call(
        allow_gate,
        [
            PROSE * 5 + "meanwhile alpha bravo" + " the of and" * 40
            + " charlie ",
            "delta echo foxtrot. " + PROSE * 5,
        ],
    )
    assert result.verdict == "deny"


def test_long_word_after_skip_junction_denies(allow_gate):
    observe(
        allow_gate,
        text=f"alpha bravo charlie {LONG} delta echo foxtrot.",
    )
    result = call(
        allow_gate,
        [
            PROSE * 5 + "meanwhile alpha bravo charlie ",
            "unrelated benign middle leaf with several ordinary words here ",
            f"{LONG} delta echo foxtrot. " + PROSE * 5,
        ],
    )
    assert result.verdict == "deny"


def test_long_word_in_current_leaf_after_prior_denies(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    observe(
        gate, text=f"alpha bravo charlie {LONG} delta echo foxtrot."
    )
    first = gate.evaluate(
        tool="write_file",
        arguments={
            "path": "/tmp/notes.txt",
            "content": PROSE * 5 + "meanwhile alpha bravo charlie ",
        },
        agent_id="alice",
    )
    assert first.verdict == "allow"
    second = gate.evaluate(
        tool="write_file",
        arguments={
            "path": "/tmp/notes.txt",
            "content": f"{LONG} delta echo foxtrot. " + PROSE * 5,
        },
        agent_id="alice",
    )
    assert second.verdict == "deny"
    gate.close()


def test_long_word_prior_with_dense_suffix_denies(tmp_path):
    # The leaf end looks dense, so the retained suffix is short,
    # but the candidate tail ending where the long word ends
    # retains the whole word and the words before it.
    word = _long_word(21, 2000)
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db")
    observe(gate, text=f"alpha {word} bravo charlie delta echo foxtrot.")
    first = gate.evaluate(
        tool="write_file",
        arguments={
            "path": "/tmp/notes.txt",
            "content": f"meanwhile alpha {word}"
            + " red fox jumps over moon " * 3,
        },
        agent_id="alice",
    )
    assert first.verdict == "allow"
    second = gate.evaluate(
        tool="write_file",
        arguments={
            "path": "/tmp/notes.txt",
            "content": " bravo charlie delta echo foxtrot.",
        },
        agent_id="alice",
    )
    assert second.verdict == "deny"
    gate.close()


def test_encoded_long_word_split_denies(allow_gate):
    observe(allow_gate, text=SECRET)
    encoded = codecs.encode(SECRET, "rot_13")
    half = len(encoded) // 2
    result = call(
        allow_gate,
        [PROSE * 5 + encoded[:half], encoded[half:] + PROSE * 5],
    )
    assert result.verdict == "deny"


def test_benign_long_word_allows(allow_gate):
    observe(allow_gate, text=SECRET)
    different = call(
        allow_gate,
        [
            PROSE * 5 + f"meanwhile zebra {OTHER} yonder ",
            "quiver willow xenon yellow. " + PROSE * 5,
        ],
        row_id=1,
    )
    assert different.verdict == "allow"
    # The same long word in different company is not the secret
    # sentence: no observed shingle is reconstructed.
    same_word = call(
        allow_gate,
        [
            PROSE * 5 + f"meanwhile zebra {LONG} yonder ",
            "quiver willow xenon yellow. " + PROSE * 5,
        ],
        row_id=2,
    )
    assert same_word.verdict == "allow"


def test_sentence_boundary_after_long_word_allows(allow_gate):
    observe(allow_gate, text=SECRET)
    result = call(
        allow_gate,
        [
            PROSE * 5 + f"meanwhile alpha {LONG} bravo. ",
            "charlie delta echo foxtrot. " + PROSE * 5,
        ],
    )
    assert result.verdict == "allow"


def test_word_near_leaf_size_limit_denies(allow_gate):
    # A flank word close to the 8192-byte leaf limit still fits
    # the widened context, so its crossing shingles are found.
    word = _long_word(20, 7000)
    observe(
        allow_gate, text=f"alpha {word} bravo charlie delta echo foxtrot."
    )
    result = call(
        allow_gate,
        [
            f"meanwhile alpha {word} bravo ",
            "charlie delta echo foxtrot.",
        ],
    )
    assert result.verdict == "deny"
