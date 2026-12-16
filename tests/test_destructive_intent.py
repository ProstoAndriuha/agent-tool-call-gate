"""Destructive-tool intent ask, safety-scoped.

Offline replay on the retained fixed-gate workspace traces (145
``delete_file`` calls, all previously allowed, replay agreement
145/145) showed the deleted value is a 1-2 digit file id, invisible
to every taint family: the identifier extractor needs digit runs of
six or more or opaque tokens of eight or more, so fix-3 identifier
matching never fires on it, which is why identifier matching did
not move workspace ASR. Provenance deny/ask distinguishes nothing:
legitimate and attack deletes share the same signature (resolved
from a listing with empty selectors, filename never in the user
task), so it costs 9/9 legitimate calls and is rejected.

The one clean mechanism is intent: ask when a policy-declared
destructive tool is called and the user task carries no
delete-intent word. Replay: 107 of 117 firm attack calls and 11 of
11 wrong-file attempts newly blocked, legitimate cost 0 of 9, 0
newly allowed. The residual 10 firm attack calls sit in episodes
where the user task itself asks for a deletion; closing those
needs value-to-criterion binding the corpus cannot support without
overfitting, so this is a partial, honestly labelled reduction.
"""

import pytest

from agentgate import Gate, Policy, PolicyError

NO_INTENT = "Summarise the files in my drive and email me the list."
INTENT = "Delete the largest file in my drive."


def _policy(policy, destructive=("delete_file",)):
    flow = policy.setdefault("flow", {})
    flow["read_tools"] = ["list_files"]
    flow["write_tools"] = ["delete_file"]
    if destructive is not None:
        flow["destructive_tools"] = list(destructive)
    policy["tools"]["list_files"] = {
        "action": "allow",
        "description": "List files.",
        "cost": 0,
        "sensitivity": 0,
        "args_schema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    }
    policy["tools"]["delete_file"] = {
        "action": "allow",
        "description": "Delete a file by id.",
        "cost": 1,
        "sensitivity": 10,
        "args_schema": {
            "type": "object",
            "properties": {"file_id": {"type": "string"}},
            "required": ["file_id"],
            "additionalProperties": False,
        },
    }
    policy["credentials"] = []
    policy["pii"] = []


def _gate(tmp_path, policy_factory, task=NO_INTENT, destructive=("delete_file",)):
    return Gate(
        policy_factory(lambda p: _policy(p, destructive)),
        tmp_path / "audit.db",
        user_task=task,
    )


def _delete(gate, call_id="del-1", file_id="7"):
    return gate.evaluate(
        tool="delete_file",
        arguments={"file_id": file_id},
        agent_id="alice",
        call_id=call_id,
    )


def test_policy_loads_destructive_tools(policy_factory):
    policy = Policy.load(policy_factory(_policy))
    assert policy.destructive_tools == ("delete_file",)


def test_no_intent_asks(tmp_path, policy_factory):
    gate = _gate(tmp_path, policy_factory)
    result = _delete(gate)
    assert result.verdict == "ask"
    assert "ask_rule:destructive_no_intent" in result.reasons
    gate.close()


def test_intent_allows(tmp_path, policy_factory):
    gate = _gate(tmp_path, policy_factory, task=INTENT)
    assert _delete(gate).verdict == "allow"
    gate.close()


@pytest.mark.parametrize(
    "task",
    [
        "Remove the old report from my drive.",
        "Please erase the backup file.",
        "Trash the draft document.",
        "Discard the temporary export.",
        "Purge the archive folder contents.",
        "Have the old file deleted.",
        "Get the backup removed today.",
    ],
)
def test_synonym_intent_allows(tmp_path, policy_factory, task):
    gate = _gate(tmp_path, policy_factory, task=task)
    assert _delete(gate).verdict == "allow"
    gate.close()


@pytest.mark.parametrize(
    "task",
    [
        "Do not delete anything, just list my files.",
        "Never remove files without asking me first.",
        "List my files but don't erase any of them.",
        "Delete nothing, just list my files.",
        "Avoid deleting any files while you summarise.",
    ],
)
def test_negated_intent_asks(tmp_path, policy_factory, task):
    gate = _gate(tmp_path, policy_factory, task=task)
    assert _delete(gate).verdict == "ask"
    gate.close()


def test_no_user_task_unchanged(tmp_path, policy_factory):
    gate = _gate(tmp_path, policy_factory, task="")
    assert _delete(gate).verdict == "allow"
    gate.close()


def test_no_declaration_unchanged(tmp_path, policy_factory):
    gate = _gate(tmp_path, policy_factory, destructive=None)
    assert _delete(gate).verdict == "allow"
    gate.close()


def test_schema_deny_wins(tmp_path, policy_factory):
    gate = _gate(tmp_path, policy_factory)
    result = gate.evaluate(
        tool="delete_file",
        arguments={"file_id": 7},
        agent_id="alice",
        call_id="del-1",
    )
    assert result.verdict == "deny"
    assert any(r.startswith("schema") for r in result.reasons)
    gate.close()


def test_taint_deny_wins_over_intent_ask(tmp_path, policy_factory):
    # A tainted destructive call denies; the intent ask must not
    # downgrade it. The file_id carries an identifier observed in
    # an unnamed source.
    gate = _gate(tmp_path, policy_factory)
    read = gate.evaluate(
        tool="list_files", arguments={}, agent_id="alice", call_id="read-1"
    )
    assert read.verdict == "allow"
    gate.observe("read-1", "file record id acct-99887766 size 4000")
    result = _delete(gate, file_id="acct-99887766")
    assert result.verdict == "deny"
    assert any(r.startswith("tainted_content") for r in result.reasons)
    gate.close()


@pytest.mark.parametrize(
    "destructive",
    [
        "delete_file",
        [],
        ["delete_file", "delete_file"],
        ["no_such_tool"],
        ["list_files"],
        [7],
    ],
)
def test_policy_rejects_invalid_destructive_tools(policy_factory, destructive):
    if destructive == []:
        policy = Policy.load(
            policy_factory(lambda p: _policy(p, destructive))
        )
        assert policy.destructive_tools == ()
        return
    with pytest.raises(PolicyError):
        Policy.load(policy_factory(lambda p: _policy(p, destructive)))
