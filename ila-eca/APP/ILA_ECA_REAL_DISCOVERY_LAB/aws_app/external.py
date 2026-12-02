"""Trusted per-case bridges to the existing Google/GitLab/read-only adapters.

No targets, token locations, security domains or material classifications come
from a model or browser. A signed-in case owner can request only an operation
already declared in the operator policy. Provider data is evidence; GitLab
reconciliation deliberately leaves the cloud human-review gate pending.
"""

from __future__ import annotations

import copy
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import re
from time import monotonic
import uuid

from ..core.artifacts import canonical_json, data_digest, parse_json
from .store import Store, actor_id, now


POLICY_SCHEMA = 'ila.eca.aws-external-policy.v1'
MAX_MATERIAL_BYTES = 2 * 1024 * 1024
IDENTIFIER = re.compile(r'[A-Za-z0-9_-]{1,100}')
COMMIT = re.compile(r'(?:[a-f0-9]{40}|[a-f0-9]{64})')


class SecretTokens:
    """Short-lived in-memory secret retrieval; no credentials in state or logs."""
    def __init__(self, client=None):
        self.client = client
        self.cache = {}

    def __call__(self, arn):
        if type(arn) is not str or not re.fullmatch(r'arn:aws:secretsmanager:us-east-1:[0-9]{12}:secret:[A-Za-z0-9/_+=.@-]+', arn):
            raise PermissionError('EXTERNAL_EXACT_SECRET_ARN_REQUIRED')
        cached = self.cache.get(arn)
        if cached and cached[0] > monotonic():
            return cached[1]
        if self.client is None:
            import boto3
            from botocore.config import Config
            self.client = boto3.client('secretsmanager', region_name='us-east-1',
                config=Config(retries={'total_max_attempts': 1}, connect_timeout=5, read_timeout=10))
        result = self.client.get_secret_value(SecretId=arn)
        value = result.get('SecretString', '')
        try:
            decoded = json.loads(value)
        except (ValueError, TypeError):
            decoded = value
        token = decoded.get('token') if type(decoded) is dict else decoded
        if type(token) is not str or not token or len(token) > 4096 or any(char.isspace() for char in token):
            raise PermissionError('EXTERNAL_TOKEN_INVALID')
        self.cache[arn] = monotonic() + 60, token
        return token


class ExternalAdapters:
    def __init__(self, policy, *, google_api=None, gitlab_factory=None, capture=None,
                 secret_loader=None, execution_kind=None):
        if (type(policy) is not dict or policy.get('schema') != POLICY_SCHEMA
                or policy.get('enabled') is not True
                or policy.get('external_send_permitted') is not True
                or policy.get('domain') != 'SYNTHETIC_ONLINE'
                or type(policy.get('approved_by')) is not str or not policy['approved_by'].strip()
                or type(policy.get('tenant')) is not str or not IDENTIFIER.fullmatch(policy['tenant'])
                or type(policy.get('cases')) is not dict):
            raise PermissionError('EXTERNAL_EXPLICIT_SYNTHETIC_POLICY_REQUIRED')
        if any(type(cid) is not str or not IDENTIFIER.fullmatch(cid) or type(cfg) is not dict
               for cid, cfg in policy['cases'].items()):
            raise ValueError('EXTERNAL_CASE_POLICY_INVALID')
        self.policy = copy.deepcopy(policy)
        self.policy_sha256 = data_digest(policy)
        self.secret = secret_loader or SecretTokens()
        self.google_api, self.gitlab_factory = google_api, gitlab_factory
        self.capture = capture
        injected = google_api is not None or gitlab_factory is not None or capture is not None
        self.execution_kind = execution_kind or ('MOCK' if injected else 'LIVE')
        if self.execution_kind not in {'LIVE', 'MOCK', 'REPLAY'}:
            raise ValueError('EXTERNAL_EXECUTION_KIND_INVALID')
        if injected and self.execution_kind == 'LIVE':
            raise PermissionError('EXTERNAL_INJECTED_TRANSPORT_MUST_NOT_CLAIM_LIVE')

    @classmethod
    def from_env(cls):
        path = os.environ.get('ILA_EXTERNAL_POLICY')
        inline = os.environ.get('ILA_EXTERNAL_POLICY_JSON')
        if bool(path) == bool(inline):
            raise PermissionError('EXTERNAL_EXACTLY_ONE_OPERATOR_POLICY_SOURCE_REQUIRED')
        if path:
            source = Path(path)
            if source.is_symlink() or not source.is_file() or source.stat().st_size > 128 * 1024:
                raise PermissionError('EXTERNAL_OPERATOR_POLICY_FILE_INVALID')
            raw = source.read_bytes()
        else:
            raw = inline.encode('utf-8')
        if len(raw) > 128 * 1024:
            raise ValueError('EXTERNAL_OPERATOR_POLICY_TOO_LARGE')
        # Duplicate keys cannot replace an operator's earlier case grant.
        return cls(parse_json(raw.decode('utf-8-sig'), duplicate_error='EXTERNAL_POLICY_DUPLICATE_KEY',
                              nonfinite_error='EXTERNAL_POLICY_NONFINITE_JSON'))

    def _case(self, cid):
        if cid not in self.policy['cases']:
            raise PermissionError('EXTERNAL_CASE_NOT_ALLOWED')
        return self.policy['cases'][cid]

    def _scope(self, service, principal, cid, roles={'OWNER'}):
        cfg = self._case(cid)
        if service.tenant != self.policy['tenant'] or service.domain != self.policy['domain']:
            raise PermissionError('EXTERNAL_DEPLOYMENT_SCOPE_MISMATCH')
        with service.store.transaction() as tx:
            case = Store.case(tx, service.tenant, cid, actor_id(principal), roles)
        if case['domain'] != self.policy['domain']:
            raise PermissionError('EXTERNAL_CASE_DOMAIN_MISMATCH')
        return cfg, case

    def _material(self, service, principal, case, *, name, kind, raw, metadata):
        if kind not in {'ENVIRONMENT', 'REQUIREMENT', 'TECHNICAL', 'OBSERVATION'}:
            raise ValueError('EXTERNAL_MATERIAL_KIND_INVALID')
        if type(raw) is not bytes or not raw or len(raw) > MAX_MATERIAL_BYTES:
            raise ValueError('EXTERNAL_MATERIAL_SIZE_INVALID')
        try:
            text = raw.decode('utf-8-sig')
        except UnicodeError:
            raise ValueError('EXTERNAL_MATERIAL_UTF8_REQUIRED') from None
        if '\x00' in text:
            raise ValueError('EXTERNAL_MATERIAL_NUL_DENIED')
        digest = sha256(raw).hexdigest()
        receipt = {**metadata, 'sha256': digest, 'size_bytes': len(raw),
                   'policy_sha256': self.policy_sha256, 'service_execution_kind': self.execution_kind}
        # Stable intake identity across retries; immutable bytes plus provenance.
        identity = data_digest({'case_id': case['case_id'], 'kind': kind, 'source': metadata.get('source'),
                                'source_version': metadata.get('source_version'), 'sha256': digest})
        mid = str(uuid.uuid5(uuid.NAMESPACE_URL, 'ila-eca-external:' + identity))
        actor = actor_id(principal)
        with service.store.transaction() as tx:
            current = Store.case(tx, service.tenant, case['case_id'], actor, {'OWNER'}, lock=True)
            if current['domain'] != self.policy['domain']:
                raise PermissionError('EXTERNAL_CASE_DOMAIN_CHANGED')
            old = tx.one('SELECT material_id,name,kind,sha256 FROM cloud_materials '
                         'WHERE tenant=? AND case_id=? AND material_id=?', (service.tenant, case['case_id'], mid))
            if old:
                if old['sha256'] != digest or old['kind'] != kind:
                    raise ValueError('EXTERNAL_IMMUTABLE_MATERIAL_CHANGED')
                return {**old, 'duplicate': True, 'receipt': receipt}
            # Random object suffix keeps an uncommitted orphan from preventing a
            # later safe intake. Orphans are not canonical database references.
            ref = service.objects.put(service.prefix(current) + '/materials/' + mid + '/' + str(uuid.uuid4()), raw)
            tx.execute('INSERT INTO cloud_materials VALUES(?,?,?,?,?,?,?,?,?,?,?)',
                (service.tenant, case['case_id'], mid, name, kind, ref['sha256'], ref['object_key'],
                 ref['version_id'], len(raw), now(), actor))
            service.store.event(tx, service.tenant, case['case_id'], None, 'EXTERNAL_MATERIAL_RECEIVED', actor,
                                {'material_id': mid, 'kind': kind, **ref, 'receipt': receipt})
        return {'material_id': mid, 'name': name, 'kind': kind, 'sha256': digest,
                'duplicate': False, 'receipt': receipt}

    def import_google(self, service, principal, case_id, file_id):
        cfg, case = self._scope(service, principal, case_id)
        allowed = cfg.get('google_files', {})
        grant = allowed.get(file_id) if type(allowed) is dict else None
        if (type(grant) is not dict or type(file_id) is not str or not re.fullmatch(r'[A-Za-z0-9_-]{1,200}', file_id)
                or grant.get('kind') not in {'ENVIRONMENT', 'REQUIREMENT', 'TECHNICAL'}
                or type(grant.get('expected_version')) is not str or not grant['expected_version']):
            raise PermissionError('GOOGLE_EXACT_FILE_VERSION_AND_KIND_GRANT_REQUIRED')
        api = self.google_api
        if api is None:
            from ..collaboration.adapters import GoogleAPI, HTTPS
            arn = cfg.get('google_token_secret_arn')
            api = GoogleAPI(HTTPS(lambda: self.secret(arn), timeout=30, max_bytes=MAX_MATERIAL_BYTES), [])
        metadata, raw = api.drive(file_id)  # Existing metadata-before/read/metadata-after guard.
        if str(metadata.get('version')) != grant['expected_version']:
            raise PermissionError('GOOGLE_OPERATOR_GRANTED_VERSION_CHANGED')
        if api.execution_kind != self.execution_kind:
            raise PermissionError('GOOGLE_EXECUTION_PROVENANCE_MISMATCH')
        return self._material(service, principal, case, name='google-' + file_id + '.txt',
            kind=grant['kind'], raw=raw, metadata={'provider': 'GOOGLE_DRIVE',
                'source': 'https://drive.google.com/file/d/' + file_id,
                'source_version': grant['expected_version'], 'provider_metadata': metadata})

    def build_catalog(self, case_id):
        cfg = self._case(case_id)
        operations = cfg.get('read_operations', [])
        if type(operations) is not list or len(operations) > 30:
            raise ValueError('READ_OPERATION_POLICY_INVALID')
        from ..incident.product_api import _host_allowed
        result, seen = [], set()
        for operation in operations:
            if (type(operation) is not dict or type(operation.get('operation_id')) is not str
                    or not IDENTIFIER.fullmatch(operation['operation_id']) or operation['operation_id'] in seen
                    or type(operation.get('target_ref')) is not str or not operation['target_ref']
                    or type(operation.get('description')) is not str or not operation['description']):
                raise ValueError('READ_OPERATION_POLICY_INVALID')
            _host_allowed(operation.get('url'), operation.get('product'), operation.get('allowed_hosts'), True)
            seen.add(operation['operation_id'])
            result.append({'operation_id': operation['operation_id'], 'target_ref': operation['target_ref'],
                'source_ref': operation['url'], 'description': operation['description'],
                'paths': ['/values/fields'], 'conditions': {'product': operation['product'],
                    'allowed_hosts': operation['allowed_hosts'], 'policy_sha256': self.policy_sha256},
                'window': {}, 'basis_type': 'UNVERIFIED_OBSERVATION', 'origin': 'EXISTING_V19_HTTP_ADAPTER',
                'effect': 'READ', 'kind': 'ADAPTER'})
        return result

    def read_material(self, service, principal, case_id, operation_id):
        cfg, case = self._scope(service, principal, case_id)
        catalog = {operation['operation_id']: operation for operation in self.build_catalog(case_id)}
        if operation_id not in catalog:
            raise PermissionError('READ_OPERATION_NOT_ALLOWED')
        operation = next(row for row in cfg['read_operations'] if row['operation_id'] == operation_id)
        capture = self.capture
        if capture is None:
            from ..incident.product_api import capture
        token = self.secret(operation['token_secret_arn']) if operation.get('token_secret_arn') else None
        result = capture(operation['url'], operation['product'], allowed_hosts=operation['allowed_hosts'],
                         allow_remote=True, token=token, timeout=10)
        if (result.get('read_only') is not True or result.get('write_operations') != 0
                or result.get('product') != operation['product']):
            raise PermissionError('READ_ADAPTER_RECEIPT_INVALID')
        observation = {'state': 'OBSERVED', 'target_ref': operation['target_ref'],
            'observed_at': result['observed_at'],
            'coverage': 'Existing guarded adapter normalized fields; no causal or health proof',
            'values': {'fields': result['fields'], 'signal': result['signal'], 'product': result['product'],
                       'response_sha256': result['response_sha256'], 'transport': result['transport']}}
        return self._material(service, principal, case, name=operation_id + '.observation.json',
            kind='OBSERVATION', raw=canonical_json(observation).encode('utf-8'),
            metadata={'provider': operation['product'], 'source': operation['url'],
                'source_version': result['observed_at'], 'operation': catalog[operation_id],
                'response_sha256': result['response_sha256']})

    def reconcile_gitlab(self, service, principal, job_id):
        actor = actor_id(principal)
        with service.store.transaction() as tx:
            job, case = Store.job(tx, service.tenant, job_id, actor, {'OWNER', 'REVIEWER'})
        cfg, _ = self._scope(service, principal, case['case_id'], {'OWNER', 'REVIEWER'})
        gitlab = cfg.get('gitlab', {})
        binding = gitlab.get('submissions', {}).get(job_id) if type(gitlab) is dict else None
        if type(binding) is not dict:
            raise PermissionError('GITLAB_OPERATOR_SUBMISSION_BINDING_REQUIRED')
        if (type(binding.get('mr_iid')) is not int or binding['mr_iid'] <= 0
                or type(binding.get('commit_sha')) is not str or not COMMIT.fullmatch(binding['commit_sha'])
                or type(binding.get('revision')) is not int or binding['revision'] != job['revision']
                or binding.get('result_sha256') != job['result_sha256'] or not job['result_sha256']
                or type(binding.get('manifest_path')) is not str or not binding['manifest_path']
                or any(part in {'', '.', '..'} for part in binding['manifest_path'].split('/'))
                or type(binding.get('reviewer_id')) is not int or binding['reviewer_id'] <= 0
                or type(binding.get('reviewer_actor')) is not str or not binding['reviewer_actor']):
            raise PermissionError('GITLAB_SUBMISSION_REVISION_HASH_OR_REVIEWER_INVALID')
        with service.store.transaction() as tx:
            Store.case(tx, service.tenant, case['case_id'], binding['reviewer_actor'], {'REVIEWER'})
        if binding['reviewer_actor'] == job['author']:
            raise PermissionError('GITLAB_INDEPENDENT_REVIEWER_REQUIRED')
        if self.gitlab_factory is None:
            from ..collaboration.adapters import GitLabAPI, HTTPS
            api = GitLabAPI(HTTPS(lambda: self.secret(gitlab.get('token_secret_arn')), header='PRIVATE-TOKEN',
                                max_bytes=MAX_MATERIAL_BYTES), gitlab.get('origin'), gitlab.get('project_id'))
        else:
            api = self.gitlab_factory(gitlab)
        if api.execution_kind != self.execution_kind:
            raise PermissionError('GITLAB_EXECUTION_PROVENANCE_MISMATCH')
        from ..collaboration.adapters import origin
        if api.origin != origin(gitlab.get('origin')) or api.project != str(gitlab.get('project_id')):
            raise PermissionError('GITLAB_CONFIGURED_PROJECT_MISMATCH')
        # Reuse the existing provider API. Do not invoke its commit/approve/merge
        # methods. Overall webhook state is never consumed as an approval.
        before = api.mr(binding['mr_iid'])
        approvals = api.user_approvals(binding['mr_iid'])
        member = api.member(binding['reviewer_id'])
        raw = api.file(binding['manifest_path'], binding['commit_sha'])
        after = api.mr(binding['mr_iid'])
        again = api.user_approvals(binding['mr_iid'])
        if before != after or approvals != again:
            raise ValueError('GITLAB_REVIEW_CHANGED_DURING_READ')
        if (before.get('iid') != binding['mr_iid'] or before.get('sha') != binding['commit_sha']
                or before.get('state') not in {'opened', 'merged'}
                or binding['reviewer_id'] not in [row.get('id') for row in before.get('reviewers', [])]
                or member.get('id') != binding['reviewer_id'] or member.get('state') != 'active'
                or member.get('locked') is True or member.get('bot') is True
                or type(member.get('access_level')) is not int or member['access_level'] < 30):
            raise PermissionError('GITLAB_CURRENT_TARGET_OR_REVIEWER_MISMATCH')
        if type(raw) is not bytes or len(raw) > MAX_MATERIAL_BYTES:
            raise ValueError('GITLAB_MANIFEST_SIZE_INVALID')
        try:
            manifest = parse_json(raw, duplicate_error='GITLAB_MANIFEST_DUPLICATE_KEY',
                                  nonfinite_error='GITLAB_MANIFEST_NONFINITE_JSON')
        except (ValueError, UnicodeError):
            raise ValueError('GITLAB_MANIFEST_JSON_REQUIRED') from None
        if data_digest(manifest) != job['result_sha256']:
            raise ValueError('GITLAB_MANIFEST_HASH_MISMATCH')
        individual = [row for row in approvals.get('approved_by', [])
                      if row.get('user', {}).get('id') == binding['reviewer_id']]
        approval_observed = False
        if len(individual) == 1 and type(individual[0].get('approved_at')) is str:
            try:
                timestamp = datetime.fromisoformat(individual[0]['approved_at'].replace('Z', '+00:00'))
                user = individual[0]['user']
                approval_observed = (timestamp.tzinfo is not None and timestamp <= datetime.now(timezone.utc)
                    and user.get('state') == 'active' and user.get('locked') is not True and user.get('bot') is not True)
            except (ValueError, KeyError, TypeError):
                pass
        receipt = {'schema': 'ila.eca.gitlab-cloud-review-evidence.v1', 'job_id': job_id,
            'case_id': case['case_id'], 'revision': job['revision'], 'result_sha256': job['result_sha256'],
            'mr_iid': binding['mr_iid'], 'commit_sha': binding['commit_sha'],
            'reviewer_id': binding['reviewer_id'], 'reviewer_actor': binding['reviewer_actor'],
            'mr': before, 'member': member, 'approvals': approvals,
            'individual_approval_observed': approval_observed, 'status': 'PENDING_REVIEW',
            'approval_granted': False, 'execution_allowed': False,
            'reason': 'CLOUD_HUMAN_REVIEW_STILL_REQUIRED_NO_AUTOMATIC_GATE_PROMOTION',
            'policy_sha256': self.policy_sha256, 'service_execution_kind': self.execution_kind,
            'observed_at': now()}
        with service.store.transaction() as tx:
            latest, current_case = Store.job(tx, service.tenant, job_id, actor, {'OWNER', 'REVIEWER'}, lock=True)
            if (latest['result_sha256'] != job['result_sha256'] or latest['revision'] != job['revision']
                    or current_case['head_job_id'] != job_id):
                raise ValueError('GITLAB_LOCAL_TARGET_CHANGED_DURING_READ')
            ref = service.objects.put(service.prefix(case) + '/external/gitlab/' + str(uuid.uuid4()) + '.json',
                                      canonical_json(receipt).encode('utf-8'))
            service.store.event(tx, service.tenant, case['case_id'], job_id, 'GITLAB_REVIEW_EVIDENCE', actor,
                                {'receipt': ref, 'approval_granted': False, 'status': 'PENDING_REVIEW'})
        return {'status': 'PENDING_REVIEW', 'individual_approval_observed': approval_observed,
                'approval_granted': False, 'execution_allowed': False, 'evidence': ref}
