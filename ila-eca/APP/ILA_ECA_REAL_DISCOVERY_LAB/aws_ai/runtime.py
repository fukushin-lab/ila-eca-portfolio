"""AgentCore AI-only LangGraph. No business DB, file store, tools, waits or retry.

ECS must commit a durable dispatch reservation before calling. After an uncertain
response it must reconcile rather than invoke this runtime again. A runtime
session/cache is deliberately not an idempotency database or business authority.
"""

import base64
import copy
from hashlib import sha256
from time import perf_counter

from ..core.artifacts import canonical_json, data_digest
from ..llm.bedrock import SDKTransport, NotDispatched, request_for
from .contract import validate_request, RESPONSE_SCHEMA, MAX_REQUEST_BYTES


class AgentRuntime:
    def __init__(self, transport=None, *, evidence_sink=None):
        self.transport = transport if transport is not None else SDKTransport()
        self.execution_kind = "MOCK" if transport is not None else "LIVE"
        self.evidence_sink = evidence_sink

    def handle(self, request):
        from ..core.workflows import Cursor, Execution, StateGraph, START, END
        from langsmith import tracing_context
        validate_request(request)
        if len(canonical_json(request).encode()) > MAX_REQUEST_BYTES:
            raise ValueError("AGENTCORE_REQUEST_TOO_LARGE")
        original = copy.deepcopy(request)
        flow = Execution()
        graph = StateGraph(Cursor)
        provider_request = None
        response = None

        def prepare():
            nonlocal provider_request
            if original["schema"] == "ila.eca.agent.repair-plan.request.v1":
                from ..incident.recovery import PLAN_INSTRUCTION, plan_schema
                instruction, definition = PLAN_INSTRUCTION, plan_schema()
            elif original["route"] == "G":
                from ..design import aws
                instruction = aws.INSTRUCTION
                definition = aws.schema(original["payload"]["stage"])
            else:
                from ..incident import reasoner
                instruction = reasoner.INSTRUCTION
                definition = reasoner.generation_schema(original["payload"])
            provider_request = request_for(instruction, original["payload"], definition,
                                           original["max_output_tokens"])

        def invoke_once():
            nonlocal response
            raw, http_status, error = b"", None, None
            dispatch, calls = "DISPATCHING", 1
            started = perf_counter()
            acquired = True
            if self.evidence_sink is not None and hasattr(self.evidence_sink, "reserve"):
                reservation = self.evidence_sink.reserve(original)
                acquired = reservation["acquired"]
                if not acquired and reservation.get("response") is not None:
                    # The original immutable receipt contains original job call
                    # counts. Returning it does not dispatch a second model call.
                    response = reservation["response"]
                    return
            try:
                if not acquired:
                    calls = 0
                    raise RuntimeError("AGENTCORE_ALREADY_RESERVED_NO_RESEND")
                http_status, raw = self.transport(copy.deepcopy(provider_request))
                if type(http_status) is not int or type(raw) is not bytes:
                    raise ValueError("AGENTCORE_PROVIDER_RESPONSE_INVALID")
                dispatch = "RESPONSE_RECEIVED"
            except NotDispatched as exc:
                dispatch, calls, error = "NOT_DISPATCHED", 0, str(exc)
            except Exception as exc:
                # No resend even if the provider invocation result is unknown.
                dispatch = "RESULT_UNKNOWN"
                error = "AGENTCORE_ALREADY_RESERVED_NO_RESEND" if not acquired else type(exc).__name__
            response = {"schema": RESPONSE_SCHEMA, "request_sha256": original["request_sha256"],
                        "job_id": original["job_id"], "case_id": original["case_id"],
                        "tenant_id": original["tenant_id"],
                        "security_domain": original["security_domain"], "route": original["route"],
                        "revision": original["revision"], "provider_request_sha256": data_digest(provider_request),
                        "http_status": http_status, "response_base64": base64.b64encode(raw).decode("ascii"),
                        "response_sha256": sha256(raw).hexdigest(), "dispatch_state": dispatch,
                        "transport_calls": calls, "actual_llm_calls": calls if self.execution_kind == "LIVE" else 0,
                        "execution_kind": self.execution_kind, "error_code": error,
                        "elapsed_seconds": round(perf_counter() - started, 3),
                        "model_id": original["model_id"], "region": original["region"]}
            response["envelope_sha256"] = data_digest(response)
            # Optional caller-provided durable sink writes raw envelope before
            # return. Runtime never reads a session-local file as business truth.
            if self.evidence_sink is not None and acquired:
                self.evidence_sink(original, copy.deepcopy(response))

        def finish():
            if data_digest(original) != data_digest(request):
                raise ValueError("AGENTCORE_INPUT_CHANGED_DURING_EXECUTION")
            flow.output = response

        for name, function in (("prepare", prepare), ("invoke", invoke_once), ("finish", finish)):
            flow.node(graph, name, function)
        graph.add_edge(START, "prepare")
        graph.add_conditional_edges("prepare", lambda _: flow.choose("invoke"))
        graph.add_conditional_edges("invoke", lambda _: flow.choose("finish"))
        graph.add_edge("finish", END)
        with tracing_context(enabled=False):
            graph.compile().invoke({"reference": original["request_sha256"], "stage": "start"},
                                   config={"callbacks": [], "recursion_limit": 8})
        if flow.error is not None:
            raise flow.error
        return flow.output
