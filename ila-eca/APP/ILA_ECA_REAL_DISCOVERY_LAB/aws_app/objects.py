"""Immutable S3 bytes. Database references include version and SHA256."""
import base64
from hashlib import sha256
from pathlib import Path


class S3Objects:
    def __init__(self, bucket, client=None):
        if client is None:
            import boto3
            from botocore.config import Config
            client = boto3.client('s3', region_name='us-east-1', config=Config(
                retries={'total_max_attempts': 1}, signature_version='s3v4'))
        self.client, self.bucket = client, bucket

    def put(self, key, body):
        digest = sha256(body).hexdigest()
        try:
            response = self.client.put_object(Bucket=self.bucket, Key=key, Body=body,
                IfNoneMatch='*', ChecksumSHA256=base64.b64encode(bytes.fromhex(digest)).decode(),
                Metadata={'sha256': digest})
        except Exception as exc:
            if getattr(exc, 'response', {}).get('Error', {}).get('Code') not in {'PreconditionFailed', '412'}:
                raise
            response = self.client.head_object(Bucket=self.bucket, Key=key)
            ref = {'object_key': key, 'version_id': response.get('VersionId'), 'sha256': digest}
            if self.get(ref) != body:
                raise ValueError('IMMUTABLE_OBJECT_ALREADY_EXISTS')
        version = response.get('VersionId')
        if not version or version == 'null':
            raise ValueError('S3_VERSIONING_REQUIRED')
        return {'object_key': key, 'version_id': version, 'sha256': digest, 'size_bytes': len(body)}

    def get(self, reference):
        response = self.client.get_object(Bucket=self.bucket, Key=reference['object_key'],
                                          VersionId=reference['version_id'])
        stream = response['Body']
        maximum = max(20 * 1024 * 1024, reference.get('size_bytes', 0))
        try:
            raw = stream.read(maximum + 1)
        finally:
            stream.close()
        if len(raw) > maximum or sha256(raw).hexdigest() != reference['sha256']:
            raise ValueError('S3_OBJECT_CONTENT_CHANGED')
        return raw

    def presign(self, reference, name):
        # Caller already checked current DB membership. URLs are bearer grants.
        from urllib.parse import quote
        safe_name = Path(name).name
        return self.client.generate_presigned_url('get_object', Params={
            'Bucket': self.bucket, 'Key': reference['object_key'], 'VersionId': reference['version_id'],
            'ResponseContentDisposition': "attachment; filename*=UTF-8''" + quote(safe_name, safe='')},
            ExpiresIn=60)


class MemoryObjects:
    """Offline deterministic object double, never production factory-selected."""
    def __init__(self):
        self.data = {}

    def put(self, key, body):
        if key in self.data and self.data[key] != body:
            raise ValueError('IMMUTABLE_OBJECT_ALREADY_EXISTS')
        self.data[key] = bytes(body)
        return {'object_key': key, 'version_id': 'mock-v1', 'sha256': sha256(body).hexdigest(),
                'size_bytes': len(body)}

    def get(self, reference):
        raw = self.data[reference['object_key']]
        if sha256(raw).hexdigest() != reference['sha256']:
            raise ValueError('S3_OBJECT_CONTENT_CHANGED')
        return raw

    def presign(self, reference, name):
        return 'https://offline.invalid/' + reference['object_key']
