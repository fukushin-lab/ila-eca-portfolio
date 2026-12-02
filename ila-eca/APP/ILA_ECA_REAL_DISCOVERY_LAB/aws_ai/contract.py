"""Versioned ECS -> AgentCore contract, bound to an immutable business request.

The authorization record is operator-controlled configuration. IAM SigV4 protects
the service call; hashes detect corruption and bind versions, not authenticate
an untrusted sender. Neither a model reply nor browser input supplies authority.
"""

from datetime import datetime, timezone
import copy
import re

from ..core.artifacts import canonical_json, data_digest

REQUEST_SCHEMA = "ila.eca.agent.request.v1"
RESPONSE_SCHEMA = "ila.eca.agent.response.v1"
MODEL_ID = "us.openai.gpt-6.2-astra"
REGION = "us-east-1"
IDENTIFIER = re.compile(r"[A-Za-z0-9_.:@-]{1,200}")
MAX_REQUEST_BYTES = 4 * 1024 * 1024
MAX_RESPONSE_BYTES = 16 * 1024 * 1024


def _authorization(value, *, check_expiry=True):
    if (type(value) is not dict or set(value) != {
            "approved_by", "classification", "external_send_permitted", "expires_at"}
            or value["classification"] != "SYNTHETIC_ONLINE"
            or value["external_send_permitted"] is not True
            or type(value["approved_by"]) is not str or not value["approved_by"].strip()):
        raise PermissionError("AGENTCORE_EXPLICIT_SYNTHETIC_EXPORT_AUTHORIZATION_REQUIRED")
    try:
        expiry = datetime.fromisoformat(value["expires_at"])
    except (ValueError, TypeError):
        raise PermissionError("AGENTCORE_EXPORT_EXPIRY_INVALID") from None
    if expiry.tzinfo is None or (check_expiry and expiry <= datetime.now(timezone.utc)):
        raise PermissionError("AGENTCORE_EXPORT_AUTHORIZATION_EXPIRED")


def validate_request(request, *, check_expiry=True):
    if type(request) is dict and request.get("schema") == "ila.eca.agent.repair-plan.request.v1":
        from .recovery_contract import validate_repair_request
        return validate_repair_request(request, check_expiry=check_expiry)
    keys = {"schema", "job_id", "case_id", "tenant_id", "security_domain", "route",
            "revision", "payload", "authorization", "model_id", "region", "max_output_tokens",
            "request_sha256"}
    if type(request) is not dict or set(request) != keys or request["schema"] != REQUEST_SCHEMA:
        raise ValueError("AGENTCORE_REQUEST_CONTRACT_INVALID")
    for name in ("job_id", "case_id", "tenant_id", "security_domain"):
        if type(request[name]) is not str or not IDENTIFIER.fullmatch(request[name]):
            raise ValueError("AGENTCORE_REQUEST_ID_INVALID")
    if (request["route"] not in {"G", "C"}
            or type(request["revision"]) is not int or request["revision"] < 1
            or request["model_id"] != MODEL_ID or request["region"] != REGION
            or type(request["max_output_tokens"]) is not int
            or not 1 <= request["max_output_tokens"] <= 128000
            or type(request["payload"]) is not dict):
        raise ValueError("AGENTCORE_REQUEST_BINDING_INVALID")
    # Historical result verification must remain possible after expiry.
    _authorization(request["authorization"], check_expiry=check_expiry)
    expected = data_digest({k: v for k, v in request.items() if k != "request_sha256"})
    if request["request_sha256"] != expected:
        raise ValueError("AGENTCORE_REQUEST_HASH_MISMATCH")
    if len(canonical_json(request).encode("utf-8")) > MAX_REQUEST_BYTES:
        raise ValueError("AGENTCORE_REQUEST_TOO_LARGE")
    packet = request["payload"]
    if request["route"] == "G":
        from ..design import aws
        if (set(packet) != {"task", "stage", "sources", "previous_proposal"}
                or type(packet["task"]) is not str or not packet["task"].strip()
                or packet["stage"] not in {"DRAFT", "FINALIZE"}
                or type(packet["sources"]) is not list or not packet["sources"]
                or (packet["previous_proposal"] is not None
                    and type(packet["previous_proposal"]) is not dict)
                or (packet["stage"] == "FINALIZE" and packet["previous_proposal"] is None)):
            raise ValueError("AGENTCORE_G_PACKET_INVALID")
        aws.validate_sources(packet["sources"])
    else:
        required = {"case_id", "incident", "hypotheses", "retired", "last_repair_outcomes",
                    "last_result_evidence_ids", "operations", "loaded_facts", "directory",
                    "omitted_fact_refs", "prior_model_assessment_is_causal_proof"}
        if (set(packet) != required or packet["case_id"] != request["case_id"]
                or type(packet["incident"]) is not dict
                or packet["prior_model_assessment_is_causal_proof"] is not False
                or any(type(packet[k]) is not list for k in required - {
                    "case_id", "incident", "prior_model_assessment_is_causal_proof"})):
            raise ValueError("AGENTCORE_C_CONTEXT_INVALID")
        for name in ("loaded_facts", "directory"):
            refs = [fact.get("fact_ref") for fact in packet[name] if type(fact) is dict]
            if (len(refs) != len(packet[name]) or len(refs) != len(set(refs))
                    or any(type(ref) is not str or not re.fullmatch(r"F[A-Za-z0-9_-]+", ref)
                           for ref in refs)):
                raise ValueError("AGENTCORE_C_FACT_ID_INVALID")
        if {f["fact_ref"] for f in packet["loaded_facts"]} - {
                f["fact_ref"] for f in packet["directory"]}:
            raise ValueError("AGENTCORE_C_FACT_DIRECTORY_MISMATCH")
        if any(type(op) is not dict or "handler" in op or op.get("effect", "READ") != "READ"
               or type(op.get("operation_id")) is not str or not op["operation_id"]
               or op.get("kind") not in {"ADAPTER", "LOCAL_RAG", "AUDIT_LOOKUP"}
               for op in packet["operations"]):
            raise PermissionError("AGENTCORE_C_READ_CATALOG_ONLY")
    return request


def make_request(*, job_id, case_id, tenant_id, security_domain, route, input_data,
                 revision, authorization, max_output_tokens=32768):
    request = {"schema": REQUEST_SCHEMA, "job_id": job_id, "case_id": case_id,
               "tenant_id": tenant_id, "security_domain": security_domain, "route": route,
               "revision": revision, "payload": copy.deepcopy(input_data),
               "authorization": copy.deepcopy(authorization), "model_id": MODEL_ID,
               "region": REGION, "max_output_tokens": max_output_tokens}
    request["request_sha256"] = data_digest(request)
    return copy.deepcopy(validate_request(request))


def session_id(request):
    """One 64-character session per durable job; no conversation cross-talk."""
    return data_digest([request["tenant_id"], request["security_domain"],
                        request["case_id"], request["job_id"]])
