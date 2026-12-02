"""AgentCore HTTP container entry point. IAM authentication is at Runtime ingress."""

import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from ..core.artifacts import canonical_json
from ..llm.bedrock import parse_json
from .contract import MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES, REGION
from .runtime import AgentRuntime


def receipt_key(request, prefix="agent-evidence"):
    # Contract identifiers exclude slashes; never interpolate model-generated keys.
    return "/".join([prefix.strip("/"), request["tenant_id"], request["security_domain"],
                     request["case_id"], request["job_id"], request["request_sha256"] + ".json"])


class S3ReceiptSink:
    """Write original model bytes inside a durable envelope before returning.

    Conditional put detects accidental repeated execution. No overwrite, retry,
    presigned URL, cross-prefix read or business approval exists in this role.
    """
    def __init__(self, bucket, *, prefix="agent-evidence", client=None):
        if not bucket or prefix != "agent-evidence":
            raise ValueError("AGENTCORE_SCOPED_RECEIPT_BUCKET_REQUIRED")
        if client is None:
            import boto3
            from botocore.config import Config
            client = boto3.client("s3", region_name=REGION, config=Config(
                region_name=REGION, signature_version="v4", proxies={},
                retries={"mode": "standard", "total_max_attempts": 1}))
        self.bucket, self.prefix, self.client = bucket, prefix, client

    def __call__(self, request, response):
        from base64 import b64encode
        from hashlib import sha256
        body = canonical_json(response).encode("utf-8")
        digest = sha256(body).hexdigest()
        result = self.client.put_object(Bucket=self.bucket, Key=receipt_key(request, self.prefix),
                               Body=body,
                               ContentType="application/json", IfNoneMatch="*",
                               ChecksumSHA256=b64encode(bytes.fromhex(digest)).decode("ascii"),
                               Metadata={"sha256": digest,
                                         "request-sha256": request["request_sha256"],
                                         "response-sha256": response["response_sha256"]})
        if not result.get("VersionId") or result["VersionId"] == "null":
            raise ValueError("AGENTCORE_S3_VERSIONING_REQUIRED")

    def reserve(self, request):
        """Acquire one durable model attempt before dispatch, or reconcile only.

        A lost reserve response might have created the marker; no path assumes
        safe resending. Existing marker without receipt returns unknown and
        requires operator reconciliation. Never delete an uncertain marker.
        """
        key = receipt_key(request, self.prefix)
        # Reserve the whole job, not only an input hash. A changed payload under
        # the same job ID cannot create a second billable provider attempt.
        marker = key.rsplit("/", 1)[0] + "/dispatch.reservation.json"
        try:
            reserved = self.client.put_object(Bucket=self.bucket, Key=marker, IfNoneMatch="*",
                                   ContentType="application/json",
                                   Body=canonical_json({"request_sha256": request["request_sha256"],
                                                        "job_id": request["job_id"],
                                                        "state": "RESERVED_NO_AUTOMATIC_RESEND"}).encode("utf-8"))
            if not reserved.get("VersionId") or reserved["VersionId"] == "null":
                return {"acquired": False, "response": None}
            return {"acquired": True}
        except Exception as exc:
            code = getattr(exc, "response", {}).get("Error", {}).get("Code")
            if code not in {"PreconditionFailed", "412", "ConditionalRequestConflict", "409"}:
                return {"acquired": False, "response": None}
        try:
            marker_obj = self.client.get_object(Bucket=self.bucket, Key=marker)
            try:
                marker_raw = marker_obj["Body"].read(16385)
            finally:
                marker_obj["Body"].close()
            reserved = parse_json(marker_raw)
            if (len(marker_raw) > 16384 or reserved != {
                    "request_sha256": request["request_sha256"], "job_id": request["job_id"],
                    "state": "RESERVED_NO_AUTOMATIC_RESEND"}):
                return {"acquired": False, "response": None}
            obj = self.client.get_object(Bucket=self.bucket, Key=key)
            try:
                raw = obj["Body"].read(MAX_RESPONSE_BYTES + 1)
            finally:
                obj["Body"].close()
            if len(raw) > MAX_RESPONSE_BYTES:
                return {"acquired": False, "response": None}
            saved = parse_json(raw)
            if saved.get("request_sha256") != request["request_sha256"]:
                return {"acquired": False, "response": None}
            return {"acquired": False, "response": saved}
        except Exception:
            return {"acquired": False, "response": None}


def handler_for(runtime):
    class Handler(BaseHTTPRequestHandler):
        server_version = "ILA-AgentCore/1"

        def log_message(self, *_args):
            # No model input, source material, token or raw response in access logs.
            pass

        def respond(self, status, value):
            body = canonical_json(value).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            self.respond(200, {"status": "Healthy"}) if self.path == "/ping" else self.respond(404, {"error": "NOT_FOUND"})

        def do_POST(self):
            if self.path != "/invocations":
                return self.respond(404, {"error": "NOT_FOUND"})
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 < length <= MAX_REQUEST_BYTES:
                    return self.respond(413, {"error": "REQUEST_SIZE_INVALID"})
                if self.headers.get("Content-Type", "").split(";")[0] != "application/json":
                    return self.respond(415, {"error": "JSON_REQUIRED"})
                request = parse_json(self.rfile.read(length))
                return self.respond(200, runtime.handle(request))
            except PermissionError:
                return self.respond(403, {"error": "EXPORT_NOT_AUTHORIZED"})
            except (ValueError, TypeError, KeyError):
                return self.respond(400, {"error": "CONTRACT_INVALID"})
            except Exception:
                # A failure after dispatch is ambiguous to ECS, never a retry cue.
                return self.respond(500, {"error": "RESULT_UNKNOWN_RECONCILE_NO_RESEND"})
    return Handler


def main():
    bucket = os.environ.get("ILA_AI_EVIDENCE_BUCKET", "")
    if not bucket:
        raise RuntimeError("ILA_AI_EVIDENCE_BUCKET_REQUIRED_FOR_DURABLE_RAW_RESPONSES")
    sink = S3ReceiptSink(bucket)
    server = ThreadingHTTPServer(("0.0.0.0", 8080), handler_for(AgentRuntime(evidence_sink=sink)))
    server.serve_forever()


if __name__ == "__main__":
    main()
