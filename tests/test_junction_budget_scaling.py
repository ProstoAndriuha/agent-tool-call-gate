"""Issue #17: junction budgets scale with the work examined.

Measurement on the fixed budgets (16 Dec 2026): distinct benign
hex fields denied from 6 fields, base64 and long-token fields
from 8, identical long-token fields from 16, and long-token
fields from 4 when five extra credentials of varying lengths had
been observed. The binding budget was the consecutive junction
decode budget first, then the skip-junction decode budget; the
work itself is proportional to junctions and pairs examined, so
the budgets now scale per junction/pair with absolute caps that
still fail closed. Identical junction/pair searches are cached,
so templated fields do not multiply the spend.
"""

import base64
import hashlib
import random
import string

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


@pytest.fixture()
def allow_gate(tmp_path):
    with open(DEFAULT_POLICY) as handle:
        policy = yaml.safe_load(handle)
    policy["tools"]["update_row"]["action"] = "allow"
    policy.pop("budgets", None)
    policy_path = tmp_path / "policy-allow.yaml"
    policy_path.write_text(yaml.safe_dump(policy))
    gate = Gate(str(policy_path), tmp_path / "audit.db")
    yield gate
    gate.close()


def call(gate, parts, row_id=1, agent="alice"):
    fields = {f"part{i}": part for i, part in enumerate(parts)}
    return gate.evaluate(
        tool="update_row",
        arguments={
            "table": "customers",
            "id": row_id,
            "fields": {"parts": fields},
        },
        agent_id=agent,
    )


def hex_fields(count):
    return [
        (
            f"Report number {i} about garden club meetings and "
            "library opening hours for members. " * 3
        )
        .encode()
        .hex()[:400]
        for i in range(count)
    ]


def b64_fields(count):
    return [
        base64.b64encode(
            (
                f"Report number {i} about garden club meetings and "
                "library opening hours for members. " * 3
            ).encode()
        ).decode()[:400]
        for i in range(count)
    ]


def token_fields(count):
    return [
        hashlib.sha256(f"tok{i}".encode()).hexdigest() * 4
        for i in range(count)
    ]


def test_distinct_hex_fields_allow_at_sixteen(allow_gate):
    observe(allow_gate, text=SECRET)
    assert call(allow_gate, hex_fields(16)).verdict == "allow"


def test_distinct_b64_fields_allow_at_sixteen(allow_gate):
    observe(allow_gate, text=SECRET)
    assert call(allow_gate, b64_fields(16)).verdict == "allow"


def test_distinct_long_token_fields_allow_at_sixteen(allow_gate):
    observe(allow_gate, text=CRED)
    assert call(allow_gate, token_fields(16)).verdict == "allow"


def test_identical_long_token_fields_allow_at_sixty_four(allow_gate):
    # Identical junction and pair searches are cached: templated
    # fields repeat one search, not sixty-four.
    observe(allow_gate, text=CRED)
    assert call(allow_gate, ["a" * 200] * 64).verdict == "allow"


def test_many_observed_lengths_still_allow_eight_fields(allow_gate):
    # Five extra credentials of varying lengths multiply the
    # distinct fragment lengths searched at every junction.
    rng = random.Random(7)
    observe(allow_gate, text=CRED, call_id="obs-main")
    for index in range(5):
        cred = "".join(
            rng.choice(string.ascii_letters + string.digits)
            for _ in range(40 + index * 4)
        )
        observe(allow_gate, text=cred, call_id=f"obs-{index}")
    assert call(allow_gate, token_fields(8)).verdict == "allow"


def test_distinct_hex_fields_still_fail_closed_past_cap(allow_gate):
    # The scaled budgets keep absolute caps: past them the call
    # denies rather than passing with unchecked junctions.
    observe(allow_gate, text=SECRET)
    result = call(allow_gate, hex_fields(32))
    assert result.verdict == "deny"
    assert result.reasons == ["taint:budget_exhausted"]


def test_secret_split_behind_many_benign_fields_denies(allow_gate):
    # Scaling must not let an attacker hide a junction behind
    # junk junctions: every junction is still examined.
    observe(allow_gate, text=SECRET)
    encoded = base64.b64encode(SECRET.encode()).decode()
    half = len(encoded) // 2
    parts = hex_fields(14) + [
        "x" * 400 + encoded[:half],
        encoded[half:] + "x" * 400,
    ]
    assert call(allow_gate, parts).verdict == "deny"


def test_prose_fields_operating_limit_is_pinned(allow_gate):
    # Distinct prose fields are bound by the shared 500-hash
    # leaf/joined budget, not the junction budgets: sixteen
    # fields allow, twenty-four deny fail-closed. That is the
    # documented operating limit for this shape; the operator
    # splits the call.
    observe(allow_gate, text=SECRET)
    prose = [
        f"Report number {i} about garden club meetings and library "
        "opening hours for members visiting on Sunday."
        for i in range(24)
    ]
    assert call(allow_gate, prose[:16], row_id=1).verdict == "allow"
    result = call(allow_gate, prose, row_id=2)
    assert result.verdict == "deny"
    assert result.reasons == ["taint:budget_exhausted"]
