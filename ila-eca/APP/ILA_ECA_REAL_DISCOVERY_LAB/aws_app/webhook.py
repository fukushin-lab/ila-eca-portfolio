"""External notifications are hints, never approval authority.

GitLab's shared token and Google's configured channel token are checked before
persisting an immutable delivery. Reconciliation re-fetches the external source
under an explicit operator mapping; webhook content cannot grant membership.
"""
import base64
import hmac
from hashlib import sha256
import json
import os
import re
from .store import Store, now
from .objects import S3Objects
from .ingress import response


def receive(store, objects, *, tenant, provider, delivery_id, raw, headers, secret):
    if provider not in {'gitlab', 'google'} or not re.fullmatch(r'[A-Za-z0-9_.:-]{1,200}', delivery_id):
        raise ValueError('WEBHOOK_PROVIDER_OR_DELIVERY_INVALID')
    token_header = 'x-gitlab-token' if provider == 'gitlab' else 'x-goog-channel-token'
    received = headers.get(token_header, '')
    if not secret or not received or not hmac.compare_digest(received, secret):
        raise PermissionError('WEBHOOK_CREDENTIAL_INVALID')
    if len(raw) > 512 * 1024:
        raise ValueError('WEBHOOK_BODY_TOO_LARGE')
    digest = sha256(raw).hexdigest()
    with store.transaction() as tx:
        old = tx.one('SELECT * FROM cloud_webhooks WHERE tenant=? AND provider=? AND delivery_id=?',
                     (tenant, provider, delivery_id))
        if old:
            if old['payload_sha256'] != digest:
                raise ValueError('WEBHOOK_DELIVERY_CHANGED')
            return {'status': old['status'], 'duplicate': True}
    key = f'tenants/{tenant}/webhooks/{provider}/{delivery_id}/{digest}.json'
    ref = objects.put(key, raw)
    with store.transaction() as tx:
        inserted = tx.execute('INSERT INTO cloud_webhooks VALUES(?,?,?,?,?,?,?,?) ON CONFLICT '
            '(tenant,provider,delivery_id) DO NOTHING', (tenant, provider, delivery_id, digest,
                ref['object_key'], ref['version_id'], 'PENDING_RECONCILIATION', now())).rowcount
        old = tx.one('SELECT * FROM cloud_webhooks WHERE tenant=? AND provider=? AND delivery_id=?',
                     (tenant, provider, delivery_id))
        if old['payload_sha256'] != digest:
            raise ValueError('WEBHOOK_DELIVERY_CHANGED')
    return {'status': 'PENDING_RECONCILIATION', 'duplicate': inserted == 0}


def handler(event, context):
    try:
        provider = event.get('pathParameters', {}).get('provider', '')
        headers = {k.lower(): v for k, v in (event.get('headers') or {}).items()}
        if event.get('requestContext', {}).get('http', {}).get('method') != 'POST':
            raise PermissionError('WEBHOOK_POST_REQUIRED')
        if event.get('rawPath') != '/webhooks/' + provider:
            raise PermissionError('WEBHOOK_PATH_INVALID')
        body = event.get('body') or ''
        if len(body) > 1024 * 1024:
            raise ValueError('WEBHOOK_BODY_TOO_LARGE')
        raw = base64.b64decode(body, validate=True) if event.get('isBase64Encoded') else body.encode('utf-8')
        # Headers used for dedup are scoped to the authenticated provider.
        delivery = headers.get('x-gitlab-event-uuid', '') if provider == 'gitlab' else (
            headers.get('x-goog-channel-id', '') + ':' + headers.get('x-goog-message-number', ''))
        import boto3
        from botocore.config import Config
        client = boto3.client('secretsmanager', region_name='us-east-1', config=Config(retries={'total_max_attempts': 1}))
        secrets = json.loads(client.get_secret_value(SecretId=os.environ['ILA_WEBHOOK_SECRET_ARN'])['SecretString'])
        result = receive(Store.from_env(), S3Objects(os.environ['S3_BUCKET']), tenant=os.environ['ILA_TENANT_ID'],
            provider=provider, delivery_id=delivery, raw=raw, headers=headers, secret=secrets.get(provider, ''))
        return response(202, result)
    except PermissionError:
        return response(403, {'error': 'WEBHOOK_NOT_AUTHORIZED'})
    except (ValueError, TypeError, KeyError):
        return response(400, {'error': 'WEBHOOK_INVALID'})
    except Exception:
        return response(503, {'error': 'WEBHOOK_PERSISTENCE_UNAVAILABLE'})
