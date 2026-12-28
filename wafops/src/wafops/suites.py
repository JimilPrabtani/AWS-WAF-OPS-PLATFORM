"""Running the payload catalogs against a deployed environment."""

from __future__ import annotations

import json
import time
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from importlib import resources
from pathlib import Path
from urllib.parse import urlparse
from uuid import uuid4

import boto3
import requests
import yaml
from botocore.exceptions import BotoCoreError, ClientError

from .config import EnvConfig
from .verdict import Probe, Verdict, probe

BROWSER_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
)


@dataclass
class Result:
    id: str
    expected: str
    actual: str
    status_code: int | None
    detail: str
    passed: bool


def _load(name: str) -> list[dict]:
    text = resources.files("wafops.payloads").joinpath(name).read_text(encoding="utf-8")
    return yaml.safe_load(text)


def _session() -> requests.Session:
    session = requests.Session()
    session.headers["User-Agent"] = BROWSER_UA
    return session


def _judge(case_id: str, expected: str, result: Probe) -> Result:
    # An ERROR is never a pass, whatever the case expected. This is the whole
    # point of the three-state verdict -- see verdict.py.
    if result.verdict is Verdict.ERROR:
        passed = False
    elif expected == "blocked":
        passed = result.verdict is Verdict.BLOCKED_BY_WAF
    else:
        passed = result.verdict is Verdict.ALLOWED

    return Result(
        id=case_id,
        expected=expected,
        actual=result.verdict.value,
        status_code=result.status_code,
        detail=result.detail,
        passed=passed,
    )


def _confirm_block(config: EnvConfig, request_id: str, started_ms: int) -> Probe:
    """Correlate a bare managed-rule 403 with a unique request in WAF logs."""
    if not config.log_group_name:
        return Probe(Verdict.ERROR, 403, "Missing WAF log group")
    try:
        logs = boto3.client("logs", region_name=config.region)
        deadline = time.monotonic() + 120
        while True:
            events = logs.filter_log_events(
                logGroupName=config.log_group_name,
                startTime=started_ms,
                filterPattern=f'"{request_id}"',
            )
            for event in events["events"]:
                entry = json.loads(event["message"])
                headers = entry.get("httpRequest", {}).get("headers", [])
                if not any(h["name"].lower() == "x-wafops-id" and h["value"] == request_id
                           for h in headers):
                    continue
                if entry.get("action") == "BLOCK":
                    rule = entry.get("terminatingRuleId", "unknown")
                    return Probe(Verdict.BLOCKED_BY_WAF, 403, f"WAF log confirmed {rule}")
                if entry.get("action") == "ALLOW":
                    return Probe(Verdict.ALLOWED, 403, "WAF allowed the request; origin returned 403")
                return Probe(Verdict.ERROR, 403, "Unexpected WAF action")
            if time.monotonic() >= deadline:
                return Probe(Verdict.ERROR, 403, "No matching WAF log within 120 seconds")
            time.sleep(5)
    except (BotoCoreError, ClientError, ValueError) as exc:
        return Probe(Verdict.ERROR, 403, f"WAF log lookup failed: {type(exc).__name__}")


def _probe_case(config: EnvConfig, session: requests.Session, method: str, url: str, **kwargs) -> Probe:
    request_id = uuid4().hex
    kwargs.setdefault("headers", {})["X-Wafops-Id"] = request_id
    started_ms = int(time.time() * 1000)
    result = probe(session, method, url, **kwargs)
    if result.verdict is Verdict.ALLOWED and result.status_code == 403:
        return _confirm_block(config, request_id, started_ms)
    return result


def run_attacks(config: EnvConfig) -> list[Result]:
    session = _session()
    results: list[Result] = []

    for case in _load("attack.yaml"):
        location = case.get("location", "query")
        url = config.target_url + "/"
        kwargs: dict = {}

        if location == "query":
            kwargs["params"] = {"q": case["payload"]}
        elif location == "uri":
            url = f"{config.target_url}/{case['payload']}"
        elif location == "header":
            kwargs["headers"] = {case.get("header", "X-Test"): case["payload"]}
        elif location == "body":
            kwargs["data"] = case["payload"]

        method = case.get("method", "POST" if location == "body" else "GET")
        result = _probe_case(config, session, method, url, **kwargs)
        if config.env == "dev" and result.verdict is Verdict.ALLOWED and result.status_code != 200:
            result = Probe(Verdict.ERROR, result.status_code, "Expected the ALB fixed response")
        results.append(_judge(case["id"], case["expect"], result))

    return results


def run_benign(config: EnvConfig) -> list[Result]:
    session = _session()
    origin = f"{urlparse(config.target_url).scheme}://{urlparse(config.target_url).netloc}"
    results: list[Result] = []

    for case in _load("benign.yaml"):
        url = config.target_url + case.get("path", "/")
        kwargs: dict = {"headers": {}}

        if case.get("user_agent"):
            kwargs["headers"]["User-Agent"] = case["user_agent"]

        # State-changing requests carry an Origin, because the origin_check rule
        # is supposed to let first-party traffic through.
        if case.get("origin"):
            kwargs["headers"]["Origin"] = origin

        if case.get("query"):
            kwargs["params"] = case["query"]

        if case.get("query_repeat"):
            key, (chunk, times) = next(iter(case["query_repeat"].items()))
            kwargs["params"] = {key: chunk * times}

        if case.get("json"):
            kwargs["json"] = case["json"]
        elif case.get("body"):
            kwargs["data"] = case["body"]

        method = case.get("method", "GET")
        result = _probe_case(config, session, method, url, **kwargs)
        # S3 denies writes to the static origin even when WAF allows them.
        static_post = config.env == "prod" and method == "POST" and result.status_code == 403
        if result.verdict is Verdict.ALLOWED and result.status_code != 200 and not static_post:
            result = Probe(Verdict.ERROR, result.status_code, "Expected HTTP 200")
        results.append(_judge(case["id"], case["expect"], result))

    return results


def verify_origin_bypass(config: EnvConfig) -> Result:
    """The most important assertion in the repository.

    In the prototype the origin bucket was public and served the site directly,
    so the WAF could be skipped entirely. This confirms that is no longer true.
    """
    if not config.origin_bypass_url:
        return Result(
            id="origin-bypass",
            expected="not-applicable",
            actual="skipped",
            status_code=None,
            detail="This environment has no separate origin to bypass (the ALB serves its own response).",
            passed=True,
        )

    session = _session()
    edge = probe(session, "GET", config.target_url + "/index.html")
    if edge.status_code != 200:
        return Result("origin-bypass", "200 via CloudFront", "error", edge.status_code,
                      "The public index must work before testing direct access.", False)
    result = probe(session, "GET", config.origin_bypass_url)

    passed = result.status_code == 403 and result.verdict is Verdict.ALLOWED
    return Result(
        id="origin-bypass",
        expected="403 from the direct origin URL",
        actual=str(result.status_code),
        status_code=result.status_code,
        detail=(
            "CloudFront served index.html and direct S3 access returned 403."
            if passed
            else "Direct S3 access did not return the expected 403."
        ),
        passed=passed,
    )


def write_report(path: Path, config: EnvConfig, sections: dict[str, list[Result]]) -> dict:
    payload = {
        "generated_at": datetime.now(UTC).isoformat(),
        "environment": config.env,
        "target_url": config.target_url,
        "web_acl": config.web_acl_name,
        "web_acl_capacity_wcu": config.web_acl_capacity,
        "rules": config.rule_summary,
        "results": {name: [asdict(r) for r in items] for name, items in sections.items()},
        "summary": {
            name: {
                "total": len(items),
                "passed": sum(1 for r in items if r.passed),
                "failed": sum(1 for r in items if not r.passed),
            }
            for name, items in sections.items()
        },
    }

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return payload
