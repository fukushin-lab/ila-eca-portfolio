"""Explicit AI-only concrete repair planning, separate from ordinary C output.

The ECS controller supplies a previously validated diagnosis and original facts.
This contract never grants execution authority or reads/writes a business DB.
The existing pure selector-plan schema/validator remain the output contract.
"""
from __future__ import annotations

import copy
import re

from ..core.artifacts import canonical_json, data_digest
from .contract import IDENTIFIER, MAX_REQUEST_BYTES, MODEL_ID, REGION, _authorization


REQUEST_SCHEMA = "ila.eca.agent.repair-plan.request.v1"
OPERATION_CONTRACT = "Only Service.spec.selector may change; no permission to execute"
AUTHORITY = "UNAPPROVED_CHANGE_CANDIDATE_NOT_EXECUTION_PERMISSION"
HASH = re.compile(r"[0-9a-f]{64}")


def validate_repair_request(request, *, check_expiry=True):
    keys = {"schema", "job_id", "case_id", "tenant_id", "security_domain", "route",
            "revision", "payload", "authorization", "model_id", "region", "max_output_tokens",
            "request_sha256"}
    if type(request) is not dict or set(request) != keys or request["schema"] != REQUEST_SCHEMA:
        raise ValueError("REPAIR_AGENT_REQUEST_CONTRACT_INVALID")
    for name in ("job_id", "case_id", "tenant_id", "security_domain"):
        if type(request[name]) is not str or not IDENTIFIER.fullmatch(request[name]):
            raise ValueError("REPAIR_AGENT_REQUEST_ID_INVALID")
    if request["security_domain"] != "SYNTHETIC_ONLINE":
        raise PermissionError("REPAIR_AGENT_SYNTHETIC_ONLINE_REQUIRED")
    if (request["route"] != "C" or type(request["revision"]) is not int or request["revision"] < 1
            or request["model_id"] != MODEL_ID or request["region"] != REGION
            or type(request["max_output_tokens"]) is not int
            or not 1 <= request["max_output_tokens"] <= 32768):
        raise ValueError("REPAIR_AGENT_REQUEST_BINDING_INVALID")
    _authorization(request["authorization"], check_expiry=check_expiry)
    if request["request_sha256"] != data_digest({k: v for k, v in request.items() if k != "request_sha256"}):
        raise ValueError("REPAIR_AGENT_REQUEST_HASH_MISMATCH")
    if len(canonical_json(request).encode("utf-8")) > MAX_REQUEST_BYTES:
        raise ValueError("REPAIR_AGENT_REQUEST_TOO_LARGE")

    payload = request["payload"]
    fields = {"case_id", "case_head", "proposal", "hypotheses", "facts", "operation", "operation_contract"}
    if (type(payload) is not dict or set(payload) != fields
            or payload["case_id"] != request["case_id"]
            or type(payload["case_head"]) is not str or not HASH.fullmatch(payload["case_head"])
            or payload["operation_contract"] != OPERATION_CONTRACT
            or type(payload["proposal"]) is not dict
            or payload["proposal"].get("next_mode") != "PROPOSE_REPAIR"
            or type(payload["hypotheses"]) is not list or not payload["hypotheses"]
            or payload["hypotheses"] != payload["proposal"].get("hypotheses")
            or type(payload["facts"]) is not list or not payload["facts"]):
        raise ValueError("REPAIR_AGENT_SAVED_PROPOSAL_AND_FACTS_REQUIRED")
    facts = payload["facts"]
    refs = [fact.get("fact_ref") for fact in facts if type(fact) is dict]
    if (len(refs) != len(facts)
            or any(type(ref) is not str or not re.fullmatch(r"F[A-Za-z0-9_-]+", ref) for ref in refs)
            or len(refs) != len(set(refs))
            or any(fact.get("scope") != request["case_id"] or type(fact.get("field")) is not dict
                   for fact in facts)):
        raise ValueError("REPAIR_AGENT_FACT_SCOPE_OR_ID_INVALID")
    # The ECS ledger must verify case_head against the saved original diagnostic
    # result. Here, enforce the shown-evidence/target structure without inventing
    # an earlier hypothesis history or treating a model hypothesis as authority.
    hypotheses = payload["hypotheses"]
    seen = set()
    for hypothesis in hypotheses:
        if (type(hypothesis) is not dict or type(hypothesis.get("id")) is not str
                or not hypothesis["id"] or hypothesis["id"] in seen
                or type(hypothesis.get("support_refs")) is not list
                or type(hypothesis.get("counter_refs")) is not list
                or any(type(ref) is not str for ref in hypothesis["support_refs"] + hypothesis["counter_refs"])
                or set(hypothesis["support_refs"] + hypothesis["counter_refs"]) - set(refs)):
            raise ValueError("REPAIR_AGENT_PROPOSAL_EVIDENCE_INVALID")
        seen.add(hypothesis["id"])
    repair = payload["proposal"].get("repair")
    supported = {h["id"] for h in hypotheses if h.get("status") == "SUPPORTED" and h["support_refs"]}
    if (type(repair) is not dict or type(repair.get("hypothesis_ids")) is not list
            or not repair["hypothesis_ids"] or any(type(h) is not str for h in repair["hypothesis_ids"])
            or set(repair["hypothesis_ids"]) - supported
            or any(type(repair.get(k)) is not str or not repair[k].strip()
                   for k in ("reason", "impact", "verification", "rollback"))):
        raise ValueError("REPAIR_AGENT_SUPPORTED_DIAGNOSIS_REQUIRED")

    from ..incident.recovery import SCHEMA
    from ..incident.kubernetes_review import _service
    operation = payload["operation"]
    resource_keys = {"apiVersion", "kind", "cluster_ref", "namespace", "name", "uid"}
    if (type(operation) is not dict or set(operation) != {"schema", "scope", "resource", "before"}
            or operation["schema"] != SCHEMA or operation["scope"] != "lab"
            or type(operation["resource"]) is not dict or set(operation["resource"]) != resource_keys):
        raise PermissionError("REPAIR_AGENT_EXACT_LAB_SELECTOR_OPERATION_REQUIRED")
    resource = operation["resource"]
    if (resource["apiVersion"] != "v1" or resource["kind"] != "Service"
            or resource["namespace"] != "ila-demo" or resource["name"] != "web"
            or any(type(resource[key]) is not str or not resource[key] or len(resource[key]) > 253
                   for key in resource_keys)):
        raise PermissionError("REPAIR_AGENT_DEMO_SERVICE_ONLY")
    _service(operation["before"], resource)
    return request


def make_repair_request(*, job_id, case_id, tenant_id, security_domain, revision,
                        authorization, input_data, max_output_tokens=8192):
    """Use a distinct durable job/call ID from the diagnostic inference.

    The runtime reserves a whole job ID. Changing a payload under an existing
    job ID is never a way to buy another attempt or bypass an UNKNOWN result.
    """
    request = {"schema": REQUEST_SCHEMA, "job_id": job_id, "case_id": case_id,
               "tenant_id": tenant_id, "security_domain": security_domain, "route": "C",
               "revision": revision, "payload": copy.deepcopy(input_data),
               "authorization": copy.deepcopy(authorization), "model_id": MODEL_ID,
               "region": REGION, "max_output_tokens": max_output_tokens}
    request["request_sha256"] = data_digest(request)
    return copy.deepcopy(validate_repair_request(request))


def validate_repair_response(request, response):
    """Verify original envelope/provider bytes; never repair model output.

    GENERATED means a structurally valid plan response, including a valid HOLD
    decision. The controller must also check value.decision == PROPOSE and must
    obtain independent human approval of its own target-bound manifest.
    """
    validate_repair_request(request, check_expiry=False)
    from .validation import validate_result
    result = validate_result(request, response)
    return {**result, "authority": AUTHORITY,
            "original_request": copy.deepcopy(request), "original_response": copy.deepcopy(response)}
