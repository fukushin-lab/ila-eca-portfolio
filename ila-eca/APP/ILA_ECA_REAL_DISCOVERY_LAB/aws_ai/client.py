"""ECS SigV4 caller. Caller owns durable reservation and timeout reconciliation."""

import copy
import re

from ..core.artifacts import canonical_json
from ..llm.bedrock import NotDispatched
from .contract import REGION, validate_request, session_id, MAX_RESPONSE_BYTES


class AgentCoreResultUnknown(RuntimeError):
    """Invocation may have been charged; this exception is never retryable."""


class AgentCoreClient:
    def __init__(self, runtime_arn, *, qualifier="DEFAULT", transport=None):
        if not re.fullmatch(r"arn:aws:bedrock-agentcore:us-east-1:\d{12}:runtime/[A-Za-z0-9_-]+", runtime_arn):
            raise ValueError("AGENTCORE_RUNTIME_ARN_INVALID")
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", qualifier):
            raise ValueError("AGENTCORE_QUALIFIER_INVALID")
        self.runtime_arn, self.qualifier, self.transport = runtime_arn, qualifier, transport

    def invoke(self, request):
        validate_request(request)
        if self.transport is not None:
            try:
                return self.transport(copy.deepcopy(request))
            except NotDispatched:
                raise
            except Exception as exc:
                raise AgentCoreResultUnknown("AGENTCORE_RESULT_UNKNOWN_NO_RESEND") from exc
        try:
            import boto3
            from botocore.config import Config
            from botocore.exceptions import ParamValidationError
            from ..llm.bedrock import require_role_credentials
            session = boto3.Session(region_name=REGION)
            require_role_credentials(session.get_credentials())
            client = session.client("bedrock-agentcore", config=Config(
                region_name=REGION, signature_version="v4", proxies={},
                connect_timeout=15, read_timeout=950,
                retries={"mode": "standard", "total_max_attempts": 1}))
        except Exception as exc:
            raise NotDispatched("AGENTCORE_SDK_PREFLIGHT_FAILED") from exc
        try:
            result = client.invoke_agent_runtime(
                agentRuntimeArn=self.runtime_arn, qualifier=self.qualifier,
                runtimeSessionId=session_id(request), contentType="application/json", accept="application/json",
                payload=canonical_json(request).encode("utf-8"))
            if result.get("contentType", "").split(";")[0] != "application/json":
                raise AgentCoreResultUnknown("AGENTCORE_UNEXPECTED_RESPONSE_TYPE_NO_RESEND")
            body = result["response"]
            try:
                raw = body.read(MAX_RESPONSE_BYTES + 1)
            finally:
                body.close()
            if len(raw) > MAX_RESPONSE_BYTES:
                raise AgentCoreResultUnknown("AGENTCORE_RESPONSE_TOO_LARGE_NO_RESEND")
            from ..llm.bedrock import parse_json
            return parse_json(raw)
        except ParamValidationError as exc:
            raise NotDispatched("AGENTCORE_SDK_REQUEST_INVALID") from exc
        except AgentCoreResultUnknown:
            raise
        except Exception as exc:
            raise AgentCoreResultUnknown("AGENTCORE_RESULT_UNKNOWN_NO_RESEND") from exc
        finally:
            client.close()
