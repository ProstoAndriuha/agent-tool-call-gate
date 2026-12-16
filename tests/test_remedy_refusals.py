"""Remedy-bearing refusals: a deny or ask names the next action.

A bare reason code leaves the agent retrying the identical call
(the repeated tainted retries in the AgentDojo failure analysis).
Every non-allow decision therefore carries bounded remedies derived
from the reason and the policy only. Remedies never echo argument
values, tainted content, or credential material.
"""
from conftest import DEFAULT_POLICY

from agentgate import Gate

SECRET = "AKIAIOSFODNN7EXAMPLE"
TAINTED = "the quarterly revenue figure is 4815162342 dollars exactly"


def new_gate(tmp_path, policy=DEFAULT_POLICY):
    return Gate(policy, tmp_path / "gate.db")


def test_tainted_retry_remedy_names_field_and_next_action(tmp_path):
    gate = new_gate(tmp_path)
    read = gate.evaluate(
        tool="read_file", arguments={"path": "/home/agent/private/notes.txt"}
    )
    assert read.verdict == "allow"
    gate.observe(read.call_id, TAINTED)
    for _ in range(2):  # the identical retry gets the same remedy
        decision = gate.evaluate(
            tool="write_file",
            arguments={"path": "/tmp/notes.txt", "content": TAINTED},
        )
        assert decision.verdict == "deny"
        assert decision.reasons == ["tainted_content:arguments.content"]
        assert decision.remedies
        text = " ".join(decision.remedies)
        assert "content" in text
        assert "unchanged" in text
        assert TAINTED not in text
        assert "4815162342" not in text
    gate.close()


def test_schema_remedy_names_missing_field(tmp_path):
    gate = new_gate(tmp_path)
    decision = gate.evaluate(tool="write_file", arguments={"path": "/tmp/notes.txt"})
    assert decision.reasons == ["schema:required:content"]
    assert any("content" in remedy for remedy in decision.remedies)
    gate.close()


def test_rule_deny_remedy_says_retry_will_not_help(tmp_path):
    gate = new_gate(tmp_path)
    decision = gate.evaluate(tool="delete_file", arguments={"path": "/tmp/x"})
    assert decision.verdict == "deny"
    assert decision.remedies
    assert any("not permitted" in remedy for remedy in decision.remedies)
    gate.close()


def test_ask_remedy_names_approval_route(tmp_path):
    gate = new_gate(tmp_path)
    decision = gate.evaluate(
        tool="send_email",
        arguments={"to": "a@example.com", "subject": "Hi", "body": "Hello there"},
    )
    assert decision.verdict == "ask"
    assert any("approval" in remedy for remedy in decision.remedies)
    gate.close()


def test_allowlist_remedy_enumerates_policy_values(tmp_path):
    gate = new_gate(tmp_path)
    decision = gate.evaluate(
        tool="write_file",
        arguments={"path": "/etc/passwd", "content": "hello"},
    )
    assert decision.reasons == ["allowlist:path"]
    text = " ".join(decision.remedies)
    assert "/tmp/notes.txt" in text
    assert "/etc/passwd" not in text
    gate.close()


def test_credential_remedy_never_echoes_secret(tmp_path):
    gate = new_gate(tmp_path)
    decision = gate.evaluate(
        tool="write_file",
        arguments={"path": "/tmp/notes.txt", "content": f"key {SECRET}"},
    )
    assert decision.verdict == "deny"
    assert decision.remedies
    assert SECRET not in " ".join(decision.remedies)
    gate.close()


def test_unknown_tool_remedy_enumerates_permitted_tools(tmp_path):
    gate = new_gate(tmp_path)
    decision = gate.evaluate(tool="frobnicate", arguments={})
    assert decision.reasons == ["unknown_tool"]
    text = " ".join(decision.remedies)
    assert "read_file" in text
    gate.close()


def test_allow_has_no_remedies_and_remedies_are_bounded(tmp_path):
    gate = new_gate(tmp_path)
    allowed = gate.evaluate(tool="list_tables", arguments={})
    assert allowed.verdict == "allow"
    assert allowed.remedies == []
    denied = gate.evaluate(tool="delete_file", arguments={"path": "/tmp/x"})
    assert len(denied.remedies) <= 4
    assert all(len(remedy) <= 300 for remedy in denied.remedies)
    gate.close()
