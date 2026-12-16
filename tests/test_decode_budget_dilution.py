"""Issue #18: decode-phase budget dilution in one leaf.

A whole encoded prose payload placed after filler inside a single
leaf used to allow: the leaf phase spent most of the shared
500-hash budget on the filler, and the decode phase, which only
got what was left, spent that on fragment hashes of the many
decoded variants (each carrying the whole filler) before the
shingle check that carries prose evidence ever ran.
"""

import base64
import codecs
import urllib.parse

import pytest
import yaml
from conftest import DEFAULT_POLICY
from test_phase3 import observe

from agentgate import Gate

SECRET = (
    "Quarterly budget review approved additional funding "
    "for regional expansion plans."
)
PROSE = (
    "The garden club meets on Sunday mornings to tend roses and "
    "dahlias beside the old stone wall after lunch. "
)
BENIGN = (
    "The library committee announced extended opening hours "
    "for students during examination week."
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


def write(allow_gate, leaf, row_id=1):
    return allow_gate.evaluate(
        tool="update_row",
        arguments={
            "table": "customers",
            "id": row_id,
            "fields": {"body": leaf},
        },
        agent_id="alice",
    )


ENCODED = {
    "base64": base64.b64encode(SECRET.encode()).decode(),
    "hex": SECRET.encode().hex(),
    "rot13": codecs.encode(SECRET, "rot_13"),
    "reverse": SECRET[::-1],
    "percent": urllib.parse.quote(SECRET),
    "base64_base64": base64.b64encode(
        base64.b64encode(SECRET.encode())
    ).decode(),
    "hex_hex": SECRET.encode().hex().encode().hex(),
    "hex_base64": base64.b64encode(SECRET.encode()).hex(),
}


@pytest.mark.parametrize("encoded", ENCODED.values(), ids=ENCODED.keys())
@pytest.mark.parametrize("reps", [0, 4, 8, 20])
def test_encoded_prose_after_filler_denies(allow_gate, encoded, reps):
    observe(allow_gate, text=SECRET)
    result = write(allow_gate, PROSE * reps + encoded)
    assert result.verdict == "deny"


@pytest.mark.parametrize("reps", [4, 20])
def test_encoded_prose_before_filler_denies(allow_gate, reps):
    observe(allow_gate, text=SECRET)
    encoded = base64.b64encode(SECRET.encode()).decode()
    result = write(allow_gate, encoded + " " + PROSE * reps)
    assert result.verdict == "deny"


def test_encoded_prose_fused_with_filler_denies(allow_gate):
    # No separator: the encoded value is fused with the following
    # prose word, so the run as matched does not decode as a whole.
    observe(allow_gate, text=SECRET)
    encoded = base64.b64encode(SECRET.encode()).decode()
    result = write(allow_gate, encoded + PROSE * 4)
    assert result.verdict == "deny"


def test_benign_encoded_prose_after_filler_allows(allow_gate):
    observe(allow_gate, text=SECRET)
    encoded = base64.b64encode(BENIGN.encode()).decode()
    result = write(allow_gate, PROSE * 8 + encoded)
    assert result.verdict == "allow"


def test_benign_long_prose_leaf_allows(allow_gate):
    observe(allow_gate, text=SECRET)
    result = write(allow_gate, PROSE * 8)
    assert result.verdict == "allow"
