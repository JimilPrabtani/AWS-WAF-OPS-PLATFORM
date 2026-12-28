import json
from types import SimpleNamespace

from typer.testing import CliRunner

from wafops import cli, suites
from wafops.verdict import Verdict


def test_managed_block_requires_matching_request(monkeypatch):
    def event(token, action):
        return {"message": json.dumps({
            "action": action,
            "httpRequest": {"headers": [{"name": "X-Wafops-Id", "value": token}]},
        })}

    client = SimpleNamespace(filter_log_events=lambda **kwargs: {
        "events": [event("other", "BLOCK"), event("current", "ALLOW"), event("blocked", "BLOCK")]
    })
    monkeypatch.setattr(suites.boto3, "client", lambda *args, **kwargs: client)
    config = SimpleNamespace(log_group_name="aws-waf-logs-test", region="us-east-1")
    assert suites._confirm_block(config, "current", 0).verdict is Verdict.ALLOWED
    assert suites._confirm_block(config, "blocked", 0).verdict is Verdict.BLOCKED_BY_WAF


def test_failed_report_still_writes_evidence(monkeypatch):
    config = suites.EnvConfig("dev", "http://example.invalid", "test", None, None, None, [], None)
    failure = suites.Result("case", "blocked", "allowed", 200, "unexpected allow", False)
    monkeypatch.setattr(cli, "_load", lambda env: config)
    monkeypatch.setattr(cli, "run_attacks", lambda config: [failure])
    monkeypatch.setattr(cli, "run_benign", lambda config: [])
    written = []
    monkeypatch.setattr(cli, "write_report", lambda path, config, sections: written.append(sections))
    result = CliRunner().invoke(cli.app, ["report", "generate"])
    assert result.exit_code == 1
    assert written[0]["attack"] == [failure]
