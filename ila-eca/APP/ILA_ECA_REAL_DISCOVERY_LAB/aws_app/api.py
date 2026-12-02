"""API Gateway Lambda entry; inference is exclusively a separate ECS task."""
import json
import os
from .auth import principal_from_event
from .ingress import parse_event, response
from .objects import S3Objects
from .service import Service, Conflict
from .store import Store


def build_service():
    import boto3
    from botocore.config import Config
    client = boto3.client('stepfunctions', region_name='us-east-1', config=Config(
        connect_timeout=5, read_timeout=10, retries={'total_max_attempts': 1}))
    machine = os.environ['STATE_MACHINE_ARN']
    def starter(jid):
        inp = json.dumps({'job_id': jid}, separators=(',', ':'))
        try:
            return client.start_execution(stateMachineArn=machine, name=jid, input=inp)['executionArn']
        except client.exceptions.ExecutionAlreadyExists:
            # Standard name uniqueness prevents a closed execution being restarted.
            arn = machine.replace(':stateMachine:', ':execution:') + ':' + jid
            existing = client.describe_execution(executionArn=arn)
            if existing['input'] != inp:
                raise ValueError('WORKFLOW_INPUT_CONFLICT')
            return arn
    def repair_starter(rid):
        from .recovery_worker import start_repair
        return start_repair(client,machine,rid)
    return Service(Store.from_env(), S3Objects(os.environ['S3_BUCKET']), starter,
                   tenant=os.environ['ILA_TENANT_ID'],repair_starter=repair_starter,
                   repair_case_id=os.environ.get('ILA_LAB_CASE_ID'))


def handler(event, context):
    try:
        principal = principal_from_event(event)
        method, path, body, headers = parse_event(event)
        status, result = build_service().dispatch(principal, method, path, body, headers)
        return response(status, result)
    except PermissionError as exc:
        return response(403, {'error': str(exc)})
    except Conflict as exc:
        return response(409, {'error': str(exc)})
    except (ValueError, TypeError, KeyError) as exc:
        code = str(exc)
        return response(400, {'error': code if code.replace('_', '').isalnum() and len(code) < 160 else 'INVALID_REQUEST'})
    except Exception:
        return response(503, {'error': 'SERVICE_UNAVAILABLE_RETRY_WITH_SAME_IDEMPOTENCY_KEY'})
