"""Bedrock Converse backend for structured G design; IAM credentials stay in SDK.

No fallback to OpenAI/Ollama, response repair, automatic resend, or AWS execution.
"""
import base64
import copy
from contextlib import closing
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from time import perf_counter
from ..core.artifacts import canonical_json, data_digest, parse_json as strict_json
from ..core.storage import connect
from .generation import reserve, _save, load_evidence, metadata_ready

MODEL_ID = "us.openai.gpt-6.2-astra"
REGION = "us-east-1"


def parse_json(raw):
    return strict_json(raw, duplicate_error="BEDROCK_DUPLICATE_JSON_KEY",
                       nonfinite_error="BEDROCK_NONFINITE_JSON")


class NotDispatched(PermissionError):
    pass


def require_role_credentials(credentials):
    """Accept SDK-managed EC2/ECS/AgentCore roles, refuse fixed key providers.

    ECS and AgentCore expose temporary execution-role credentials through the
    container credential provider. Do not inspect or copy credential values.
    """
    if credentials is None or credentials.method not in {
            "iam-role", "container-role", "assume-role-with-web-identity"}:
        raise NotDispatched("BEDROCK_WORKLOAD_ROLE_CREDENTIALS_REQUIRED")


class SDKTransport:
    """Capture the original HTTP response body; boto3 handles SigV4 and IMDS."""
    def __call__(self, request):
        try:
            import boto3
            from botocore.config import Config
            from botocore.exceptions import ParamValidationError
            session = boto3.Session(region_name=REGION)
            credentials = session.get_credentials()
            require_role_credentials(credentials)
            client = session.client("bedrock-runtime", config=Config(
                region_name=REGION, signature_version="v4", proxies={},
                connect_timeout=15, read_timeout=900,
                retries={"mode": "standard", "total_max_attempts": 1},
            ))
        except NotDispatched:
            raise
        except Exception as exc:
            raise NotDispatched("BEDROCK_SDK_PREFLIGHT_FAILED") from exc
        received = {}

        def capture(response_dict=None, **kwargs):
            if response_dict is not None:
                body = response_dict.get("body")
                if isinstance(body, bytes):
                    received.update(status=response_dict["status_code"], body=body)

        client.meta.events.register("before-parse.bedrock-runtime.Converse", capture)
        try:
            client.converse(**request)
        except ParamValidationError as exc:
            raise NotDispatched("BEDROCK_SDK_REQUEST_INVALID") from exc
        except Exception:
            if not received:
                raise
        finally:
            client.close()
        if not received:
            raise ValueError("BEDROCK_ORIGINAL_HTTP_RESPONSE_UNAVAILABLE")
        return received["status"], received["body"]


@dataclass(frozen=True)
class BedrockRuntime:
    transport: object
    authorization: dict
    max_output_tokens: int = 32768
    execution_kind: str = "LIVE"


class BedrockHost:
    """Explicit operator configuration, selected cases, G only, synthetic LAB."""
    def __init__(self, config, transport=None):
        expected = {"provider", "region", "model_id", "max_output_tokens",
                    "allowed_case_ids", "external_send_permitted", "classification", "approved_by"}
        if (type(config) is not dict or set(config) != expected
                or config["provider"] != "BEDROCK" or config["region"] != REGION
                or config["model_id"] != MODEL_ID
                or type(config["max_output_tokens"]) is not int
                or not 1 <= config["max_output_tokens"] <= 128000
                or config["external_send_permitted"] is not True
                or config["classification"] != "SYNTHETIC_ONLINE"
                or type(config["approved_by"]) is not str or not config["approved_by"].strip()
                or type(config["allowed_case_ids"]) is not list or not config["allowed_case_ids"]
                or any(type(cid) is not str or not cid for cid in config["allowed_case_ids"])):
            raise PermissionError("BEDROCK_EXPLICIT_HOST_CONFIGURATION_REQUIRED")
        self.config = copy.deepcopy(config)
        self.transport = transport if transport is not None else SDKTransport()
        self.execution_kind = "MOCK" if transport is not None else "LIVE"

    def binding(self, case_id):
        # An explicit run after a backend upgrade is a new, auditable attempt.
        return data_digest({"host_configuration": self.config,
                            "backend_sha256": sha256(Path(__file__).read_bytes()).hexdigest()})

    def runtime(self, case_id):
        if case_id not in self.config["allowed_case_ids"]:
            raise PermissionError("BEDROCK_CASE_NOT_AUTHORIZED")
        return BedrockRuntime(self.transport, {**self.config, "case_id": case_id},
                              self.config["max_output_tokens"], self.execution_kind)


def request_for(instruction, packet, schema, max_output_tokens):
    # Full packet and original schema are retained; no strict-JSON subset rewrite.
    return {"modelId": MODEL_ID,
            "system": [{"text": instruction}],
            "messages": [{"role": "user", "content": [{"text": canonical_json({
                "input": packet, "response_schema": schema})}]}],
            "inferenceConfig": {"maxTokens": max_output_tokens},
            "additionalModelRequestFields": {"reasoning": {"effort": "high"}},
            "serviceTier": {"type": "default"}}


def output_text(envelope):
    if envelope.get("stopReason") != "end_turn":
        raise ValueError("BEDROCK_GENERATION_NOT_COMPLETE")
    message = envelope.get("output", {}).get("message", {})
    if message.get("role") != "assistant":
        raise ValueError("BEDROCK_ASSISTANT_MESSAGE_REQUIRED")
    parts = []
    for block in message.get("content", []):
        if set(block) == {"text"} and type(block["text"]) is str:
            parts.append(block["text"])
        elif set(block) == {"reasoningContent"}:
            continue
        else:
            raise ValueError("BEDROCK_NON_TEXT_OR_TOOL_OUTPUT_REFUSED")
    if not parts or not "\n".join(parts).strip():
        raise ValueError("BEDROCK_EMPTY_OUTPUT")
    return "\n".join(parts)


def verify(saved, input_record, input_row):
    condition = input_record["condition"]
    if (saved["input_record_sha256"] != data_digest(input_row)
            or input_record["condition_sha256"] != data_digest(condition)):
        raise ValueError("BEDROCK_INPUT_BINDING_CHANGED")
    expected = request_for(condition["instruction"], condition["input"],
                           condition["schema"], condition["max_output_tokens"])
    if condition["request"] != expected or saved["request_sha256"] != data_digest(expected):
        raise ValueError("BEDROCK_REQUEST_CHANGED")
    raw = base64.b64decode(saved["response_base64"], validate=True)
    if sha256(raw).hexdigest() != saved["response_sha256"]:
        raise ValueError("BEDROCK_RESPONSE_CHANGED")
    if saved["status"] == "GENERATED":
        envelope = parse_json(raw)
        if saved["http_status"] != 200 or parse_json(output_text(envelope)) != saved["value"]:
            raise ValueError("BEDROCK_OUTPUT_CHANGED")
        if saved["usage"] != envelope.get("usage"):
            raise ValueError("BEDROCK_USAGE_CHANGED")
    return saved


def infer(db, *, scope, request_id, instruction, input_data, schema, validator, runtime):
    if type(runtime) is not BedrockRuntime or not callable(runtime.transport) or scope != "lab":
        raise PermissionError("BEDROCK_TRUSTED_LAB_RUNTIME_REQUIRED")
    # Recheck host authority at dispatch, rather than trusting the model/form.
    auth = copy.deepcopy(runtime.authorization)
    policy = {k: v for k, v in auth.items() if k != "case_id"}
    BedrockHost(policy).runtime(auth.get("case_id"))
    if (runtime.max_output_tokens != policy["max_output_tokens"]
            or runtime.execution_kind not in {"LIVE", "MOCK"}):
        raise PermissionError("BEDROCK_RUNTIME_CONFIGURATION_CHANGED")
    request = request_for(instruction, input_data, schema, runtime.max_output_tokens)
    condition = {"transport": "BEDROCK_CONVERSE_V1", "route": "G", "request_id": request_id,
                 "instruction": instruction, "input": copy.deepcopy(input_data),
                 "schema": copy.deepcopy(schema), "request": request, "region": REGION,
                 "max_output_tokens": runtime.max_output_tokens, "authorization": auth,
                 "execution_kind": runtime.execution_kind,
                 "adapter_sha256": sha256(Path(__file__).read_bytes()).hexdigest()}
    source = "bedrock-route://G/" + request_id
    iid, new = reserve(db, scope, source, "cloud_route_bedrock_input_v1",
                       {"condition": condition, "condition_sha256": data_digest(condition)})
    if not metadata_ready(db, iid, scope):
        raise ValueError("BEDROCK_INPUT_METADATA_PENDING_NO_RESEND")
    row, record = load_evidence(db, iid, scope)
    if not new:
        with closing(connect(db)) as con:
            rows = con.execute("SELECT evidence_id FROM evidence WHERE scope=? AND source=? "
                               "AND adapter='cloud_route_bedrock_result_v1'", (scope, source)).fetchall()
        if len(rows) != 1 or not metadata_ready(db, rows[0][0], scope):
            return {"route": "G", "status": "HOLD", "value": None,
                    "input_evidence_id": iid, "evidence_id": iid,
                    "actual_llm_calls": None, "cache_hit": True,
                    "record_state": "RESERVED_RESULT_NOT_RECEIVED",
                    "error_code": "BEDROCK_RESULT_UNKNOWN_OR_AMBIGUOUS_NO_RESEND"}
        _, saved = load_evidence(db, rows[0][0], scope)
        verify(saved, record, row)
        return {**saved, "evidence_id": rows[0][0], "actual_llm_calls": 0, "cache_hit": True}
    body = b""
    http_status = None
    value = usage = error = None
    dispatch = "NOT_DISPATCHED"
    calls = 0
    started = perf_counter()
    interrupted = None
    try:
        calls = 1
        dispatch = "DISPATCHING"
        http_status, body = runtime.transport(copy.deepcopy(request))
        dispatch = "RESPONSE_RECEIVED"
        if type(http_status) is not int or type(body) is not bytes:
            body = b""
            raise ValueError("BEDROCK_TRANSPORT_RESPONSE_INVALID")
        envelope = parse_json(body)
        usage = envelope.get("usage")
        if http_status != 200:
            raise ValueError("BEDROCK_HTTP_" + str(http_status))
        value = parse_json(output_text(envelope))
        before = data_digest(value)
        checked = validator(copy.deepcopy(value))
        if data_digest(checked) != before:
            raise ValueError("BEDROCK_VALIDATOR_CHANGED_VALUE")
    except BaseException as exc:
        if isinstance(exc, NotDispatched):
            calls, dispatch = 0, "NOT_DISPATCHED"
        elif dispatch == "DISPATCHING":
            dispatch = "RESULT_UNKNOWN"
        error = str(exc) if isinstance(exc, (ValueError, NotDispatched)) else type(exc).__name__
        value = None
        if not isinstance(exc, Exception):
            error, interrupted = "BEDROCK_INTERRUPTED", exc
    saved = {"route": "G", "status": "GENERATED" if error is None else "HOLD", "value": value,
             "error_code": error, "input_evidence_id": iid, "input_record_sha256": data_digest(row),
             "request_sha256": data_digest(request), "http_status": http_status,
             "response_base64": base64.b64encode(body).decode(), "response_sha256": sha256(body).hexdigest(),
             "usage": usage, "region": REGION, "model_id": MODEL_ID,
             "actual_llm_calls": calls if runtime.execution_kind == "LIVE" else 0,
             "transport_calls": calls, "execution_kind": runtime.execution_kind,
             "dispatch_state": dispatch, "elapsed_seconds": round(perf_counter()-started,3),
             "external_llm_used": runtime.execution_kind == "LIVE" and calls > 0,
             "semantic_quality": "NOT_AUTOMATICALLY_EVALUATED", "human_approved": False,
             "cloud_resources_created": False, "repair_or_apply_executed": False}
    eid = _save(db, scope, source, "cloud_route_bedrock_result_v1", saved)
    result = {**saved, "evidence_id": eid, "cache_hit": False}
    if interrupted is not None:
        interrupted.route_call = result
        raise interrupted
    return result
