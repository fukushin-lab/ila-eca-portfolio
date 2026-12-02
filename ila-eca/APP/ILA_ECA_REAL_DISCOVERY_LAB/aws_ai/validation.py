"""ECS deterministic verification using the unchanged G and C core validators."""

import base64
import copy
from hashlib import sha256

from ..core.artifacts import canonical_json, data_digest, render_template
from ..llm.bedrock import output_text, parse_json, request_for
from .contract import validate_request, RESPONSE_SCHEMA


def validate_result(request, response):
    validate_request(request, check_expiry=False)
    expected_keys = {"schema", "request_sha256", "job_id", "case_id", "tenant_id", "security_domain",
                     "route", "revision", "provider_request_sha256", "http_status", "response_base64",
                     "response_sha256", "dispatch_state", "transport_calls", "actual_llm_calls",
                     "execution_kind", "error_code", "elapsed_seconds", "model_id", "region", "envelope_sha256"}
    if (type(response) is not dict or set(response) != expected_keys
            or response["schema"] != RESPONSE_SCHEMA
            or response["envelope_sha256"] != data_digest({k: v for k, v in response.items()
                                                           if k != "envelope_sha256"})):
        raise ValueError("AGENTCORE_RESPONSE_ENVELOPE_CHANGED")
    for key in ("request_sha256", "job_id", "case_id", "tenant_id", "security_domain", "route",
                "revision", "model_id", "region"):
        if response[key] != request[key]:
            raise ValueError("AGENTCORE_RESPONSE_BINDING_MISMATCH")
    if (response["execution_kind"] not in {"MOCK", "LIVE"}
            or response["dispatch_state"] not in {"NOT_DISPATCHED", "RESULT_UNKNOWN", "RESPONSE_RECEIVED"}
            or type(response["transport_calls"]) is not int or response["transport_calls"] not in {0, 1}
            or response["actual_llm_calls"] != (response["transport_calls"]
                                               if response["execution_kind"] == "LIVE" else 0)
            or (response["dispatch_state"] == "NOT_DISPATCHED" and response["transport_calls"] != 0)
            or (response["dispatch_state"] == "RESPONSE_RECEIVED"
                and (response["transport_calls"] != 1 or type(response["http_status"]) is not int))):
        raise ValueError("AGENTCORE_RESPONSE_DISPATCH_INVALID")
    raw = base64.b64decode(response["response_base64"], validate=True)
    if sha256(raw).hexdigest() != response["response_sha256"]:
        raise ValueError("AGENTCORE_PROVIDER_RESPONSE_CHANGED")
    packet = request["payload"]
    if request["schema"] == "ila.eca.agent.repair-plan.request.v1":
        from ..incident.recovery import PLAN_INSTRUCTION, plan_schema, validate_plan
        instruction, definition = PLAN_INSTRUCTION, plan_schema()
        validator = lambda value: validate_plan(value, packet)
    elif request["route"] == "G":
        from ..design import aws
        instruction, definition = aws.INSTRUCTION, aws.schema(packet["stage"])
        validator = lambda value: aws.validate(value, packet["sources"], packet["stage"])
    else:
        from ..incident import reasoner
        instruction, definition = reasoner.INSTRUCTION, reasoner.generation_schema(packet)
        validator = lambda value: reasoner.validate(value, packet)
    if response["provider_request_sha256"] != data_digest(request_for(
            instruction, packet, definition, request["max_output_tokens"])):
        raise ValueError("AGENTCORE_PROVIDER_REQUEST_CHANGED")
    value = usage = None
    error = response["error_code"]
    if response["dispatch_state"] != "RESPONSE_RECEIVED":
        error = error or "AGENTCORE_RESULT_UNKNOWN_NO_RESEND"
    else:
        try:
            envelope = parse_json(raw)
            usage = envelope.get("usage")
            if response["http_status"] != 200:
                raise ValueError("BEDROCK_HTTP_" + str(response["http_status"]))
            original = parse_json(output_text(envelope))
            checked = validator(copy.deepcopy(original))
            if data_digest(checked) != data_digest(original):
                raise ValueError("AGENTCORE_VALIDATOR_CHANGED_VALUE")
            value = original
        except Exception as exc:
            error = str(exc) if isinstance(exc, (ValueError, PermissionError)) else type(exc).__name__
    if error is not None:
        value = None
    return {"status": "GENERATED" if error is None and value is not None else "HOLD",
            "value": value, "error_code": error, "usage": usage,
            "request_sha256": request["request_sha256"], "response_sha256": response["response_sha256"],
            "dispatch_state": response["dispatch_state"], "actual_llm_calls": response["actual_llm_calls"],
            "transport_calls": response["transport_calls"], "execution_kind": response["execution_kind"],
            "approval_granted": False, "infrastructure_writes": 0,
            "semantic_correctness": "NOT_PROVEN", "iac_validation": "NOT_RUN"}


def render_artifacts(request, validated):
    """Return immutable bytes; ECS chooses scoped object keys and commits registry."""
    if request.get("schema") == "ila.eca.agent.repair-plan.request.v1":
        raise PermissionError("REPAIR_PLAN_REQUIRES_EXPLICIT_CHANGE_REVIEW")
    if validated["status"] != "GENERATED" or validated["value"] is None:
        raise ValueError("AGENTCORE_VALIDATED_GENERATION_REQUIRED")
    value = validated["value"]
    metadata = {"request_sha256": request["request_sha256"], "revision": request["revision"],
                "route": request["route"], "proposal": value, "validation": validated,
                "case_id": request["case_id"], "sources": request["payload"].get("sources"),
                "authority": "DRAFT_UNAPPROVED_NOT_EFFECTIVE_BASELINE"}
    if request["route"] == "G":
        from ..design import aws
        metadata["expression_checks"] = aws.expression_assessment(value)
        content, _ = render_template(aws.TEMPLATE,
                                    {"title": value["title"], "body": value["design_markdown"]
                                     + "\n\n## 検査記録\nAWS実機検証・承認・構築は未実施。\n"
                                     + canonical_json(metadata)},
                                    template_version="aws-agentcore-design-v1")
        return {"report.md": content, "design.json": canonical_json(metadata).encode("utf-8"),
                "main.tf.json": canonical_json(value["terraform"]).encode("utf-8")}
    body = "# 障害調査の提案\n\n" + value["summary"] + "\n\n"
    body += "調査操作・修復は実行していません。因果関係の正しさは人による確認が必要です。\n\n"
    body += "```json\n" + canonical_json(metadata) + "\n```\n"
    return {"report.md": body.encode("utf-8"),
            "incident.json": canonical_json(metadata).encode("utf-8")}


def build_incident_context(*, case_id, incident, facts, hypotheses=(), retired=(), operations=(),
                           repair_outcomes=(), last_result_evidence_ids=(), requested_fact_refs=()):
    """Reproduce Investigation.context ordering from backend-verified immutable facts.

    Call only after case/domain ACL and evidence/hash verification. No client
    directory, arbitrary model tools or executable handler is accepted here.
    """
    if not isinstance(incident, dict) or type(facts) is not list:
        raise ValueError("AGENTCORE_INCIDENT_SERVER_SNAPSHOT_REQUIRED")
    items = copy.deepcopy(facts)
    refs = {r for h in hypotheses for r in h["support_refs"] + h["counter_refs"]}
    refs.update(requested_fact_refs)
    essential = [f for f in items if f["fact_ref"] in refs]
    latest = [f for f in items if f["evidence_id"] in last_result_evidence_ids and f not in essential]
    other = latest + [f for f in reversed(items) if f not in essential and f not in latest]
    return {"case_id": case_id,
            "incident": copy.deepcopy({k: v for k, v in incident.items() if k != "evidence_selections"}),
            "hypotheses": copy.deepcopy(list(hypotheses)), "retired": copy.deepcopy(list(retired)),
            "last_repair_outcomes": copy.deepcopy(list(repair_outcomes)[-2:]),
            "last_result_evidence_ids": list(last_result_evidence_ids),
            "operations": copy.deepcopy(list(operations)), "loaded_facts": essential + other,
            "directory": [{k: v for k, v in f.items() if k != "field"} for f in items],
            "omitted_fact_refs": [], "prior_model_assessment_is_causal_proof": False}
