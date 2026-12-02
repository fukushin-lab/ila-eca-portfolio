"""Authenticated business operations. No model inference in HTTP handlers."""
import base64
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
import re
import uuid

from ..core.artifacts import canonical_json, data_digest
from .store import Store, actor_id, now

ID = re.compile(r'[A-Za-z0-9_-]{1,100}')
ACTIVE = {'ACCEPTED', 'RUNNING'}


class Conflict(ValueError):
    pass


class Service:
    def __init__(self, store, objects, starter, *, tenant='lab', domain='SYNTHETIC_ONLINE',
                 repair_starter=None, repair_case_id=None):
        if not ID.fullmatch(tenant) or not ID.fullmatch(domain):
            raise ValueError('DEPLOYMENT_SCOPE_INVALID')
        self.store, self.objects, self.starter = store, objects, starter
        self.tenant, self.domain = tenant, domain
        self.repair_starter, self.repair_case_id = repair_starter, repair_case_id

    def prefix(self, case):
        return f"tenants/{self.tenant}/domains/{case['domain']}/cases/{case['case_id']}"

    def case(self, tx, cid, actor=None, roles=None, *, lock=False):
        case = Store.case(tx, self.tenant, cid, actor, roles, lock=lock)
        if case['domain'] != self.domain:
            raise PermissionError('DEPLOYMENT_DOMAIN_MISMATCH')
        return case

    def job(self, tx, jid, actor=None, roles=None, *, lock=False):
        job, case = Store.job(tx, self.tenant, jid, actor, roles, lock=lock)
        if case['domain'] != self.domain:
            raise PermissionError('DEPLOYMENT_DOMAIN_MISMATCH')
        return job, case

    def dispatch(self, principal, method, path, body, headers):
        parts = path.strip('/').split('/')
        actor = actor_id(principal)
        if len(parts) in {2,3} and parts[0]=='repairs' and ID.fullmatch(parts[1]):
            from .recovery import Registry
            registry=Registry(self.store,self.objects,tenant=self.tenant)
            if len(parts)==2 and method=='GET':return 200,registry.public(parts[1],actor)
            if len(parts)==3 and parts[2]=='reconcile' and method=='POST':
                return 202,registry.request_execution(parts[1],actor,body)
        if parts == ['cases']:
            if method == 'GET':
                with self.store.transaction() as tx:
                    cases = tx.all('SELECT c.* FROM cloud_cases c JOIN cloud_members m '
                        'ON c.tenant=m.tenant AND c.case_id=m.case_id WHERE c.tenant=? AND c.domain=? AND m.actor=? '
                        'ORDER BY c.created_at DESC', (self.tenant, self.domain, actor))
                    return 200, {'cases': [{**case, 'security_domain': case['domain']} for case in cases]}
            if method == 'POST':
                return 201, self.create_case(actor, body, headers.get('idempotency-key'))
        if len(parts) in {2, 3} and parts[0] == 'cases' and ID.fullmatch(parts[1]):
            cid = parts[1]
            with self.store.transaction() as tx:
                case = self.case(tx, cid, actor)
                if len(parts) == 2 and method == 'GET':
                    return 200, {**case, 'security_domain': case['domain']}
                if len(parts) == 3 and parts[2] == 'materials' and method == 'GET':
                    return 200, {'materials': tx.all('SELECT material_id,name,kind,sha256,size_bytes,created_at '
                        'FROM cloud_materials WHERE tenant=? AND case_id=? ORDER BY created_at', (self.tenant, cid))}
                if len(parts) == 3 and parts[2] == 'jobs' and method == 'GET':
                    return 200, {'jobs': [self.public_job(row) for row in tx.all(
                        'SELECT * FROM cloud_jobs WHERE tenant=? AND case_id=? ORDER BY revision DESC', (self.tenant, cid))]}
                if len(parts)==3 and parts[2]=='repairs' and method=='GET':
                    rows=tx.all('SELECT repair_id FROM cloud_repairs WHERE tenant=? AND case_id=? ORDER BY updated_at DESC',
                                (self.tenant,cid))
                    ids=[r['repair_id'] for r in rows]
                else:ids=None
                if len(parts) == 3 and parts[2] == 'history' and method == 'GET':
                    # A full legacy backup can contain multiple old cases; only
                    # its migration owner sees an index. Original bytes/rows are
                    # exported by the privileged operator CLI, never this API.
                    self.case(tx, cid, actor, {'OWNER'})
                    imports = tx.all('SELECT import_id,manifest_json,created_at FROM cloud_legacy_imports '
                                     'WHERE tenant=? AND case_id=?', (self.tenant, cid))
                    return 200, {'imports': [{'import_id': row['import_id'], 'created_at': row['created_at'],
                        'archive_mode': 'LOSSLESS_READ_ONLY_HISTORY', 'approvals_promoted': False} for row in imports]}
            if ids is not None:
                from .recovery import Registry
                registry=Registry(self.store,self.objects,tenant=self.tenant)
                return 200,{'repairs':[registry.public(rid,actor) for rid in ids]}
            if len(parts) == 3 and parts[2] == 'materials' and method == 'POST':
                idem = self.intake_key(headers.get('idempotency-key'))
                return 201, self.upload(cid, actor, body, idem=idem)
            if len(parts) == 3 and parts[2] == 'jobs' and method == 'POST':
                return 202, self.submit(cid, actor, body, headers.get('idempotency-key'))
        if len(parts) in {2, 3} and parts[0] == 'jobs' and ID.fullmatch(parts[1]):
            jid = parts[1]
            if len(parts)==3 and parts[2]=='repair' and method=='POST':
                with self.store.transaction() as tx:
                    job,case=self.job(tx,jid,actor,{'OWNER'})
                if not self.repair_starter or case['case_id']!=self.repair_case_id:
                    raise PermissionError('LAB_RECOVERY_CASE_NOT_AUTHORIZED')
                if body!={}:raise ValueError('REPAIR_PLAN_INPUT_IS_SAVED_INVESTIGATION_ONLY')
                from .recovery import Registry
                return 202,Registry(self.store,self.objects,tenant=self.tenant).create(
                    jid,actor,headers.get('idempotency-key'),self.repair_starter)
            if len(parts) == 3 and parts[2] == 'approval' and method == 'POST':
                return 200, self.approve(jid, actor, body)
            with self.store.transaction() as tx:
                job, case = self.job(tx, jid, actor)
                if len(parts) == 2 and method == 'GET':
                    return 200, self.public_job(job)
                if len(parts) == 3 and parts[2] == 'artifacts' and method == 'GET':
                    manifest = json.loads(job['manifest_json'] or '{}')
                    if job['result_sha256'] and data_digest(manifest) != job['result_sha256']:
                        raise Conflict('ARTIFACT_MANIFEST_CHANGED')
                    artifacts = []
                    for name, ref in manifest.get('artifacts', {}).items():
                        download_name = f"{case['case_id']}_r{job['revision']}_{name}"
                        artifacts.append({'name': name, 'sha256': ref['sha256'], 'revision': job['revision'],
                            'url': self.objects.presign(ref, download_name)})
                    return 200, {'artifacts': artifacts, 'revision': job['revision'],
                                 'artifact_sha256': job['result_sha256'], 'result_sha256': job['result_sha256']}
        return 404, {'error': 'ROUTE_NOT_FOUND'}

    @staticmethod
    def public_job(job):
        keys = ('job_id', 'case_id', 'route', 'revision', 'status', 'created_at', 'updated_at',
                'result_sha256', 'error_code', 'execution_arn')
        return {key: job.get(key) for key in keys}

    @staticmethod
    def intake_key(value):
        if type(value) is not str or not re.fullmatch(r'[A-Za-z0-9_-]{8,100}', value):
            raise ValueError('IDEMPOTENCY_KEY_REQUIRED')
        return value

    def reserve_intake(self, tx, *, actor, operation, idem, fingerprint, cid):
        """Reserve and finish in one DB transaction; no committed pending row.

        PostgreSQL's unique constraint serializes concurrent creation before a
        case exists. Material intake additionally locks its existing case head.
        A losing INSERT waits for the winner, then reads its committed response.
        """
        inserted = tx.execute('INSERT INTO cloud_intakes '
            '(tenant,actor,operation,idempotency_key,request_hash,case_id,response_json,created_at) '
            'VALUES(?,?,?,?,?,?,NULL,?) ON CONFLICT (tenant,actor,operation,idempotency_key) DO NOTHING',
            (self.tenant, actor, operation, idem, fingerprint, cid, now())).rowcount
        row = tx.one('SELECT * FROM cloud_intakes WHERE tenant=? AND actor=? AND operation=? AND idempotency_key=?',
                     (self.tenant, actor, operation, idem), lock=True)
        if row is None or row['request_hash'] != fingerprint or row['case_id'] != cid:
            raise Conflict('IDEMPOTENCY_KEY_CHANGED_REQUEST')
        if inserted == 0:
            if row['response_json'] is None:
                raise Conflict('INTAKE_RESULT_UNKNOWN_NO_REISSUE')
            return json.loads(row['response_json'])
        return None

    def finish_intake(self, tx, *, actor, operation, idem, result):
        tx.execute('UPDATE cloud_intakes SET response_json=? '
            'WHERE tenant=? AND actor=? AND operation=? AND idempotency_key=?',
            (canonical_json(result), self.tenant, actor, operation, idem))

    def create_case(self, actor, body, idem):
        idem = self.intake_key(idem)
        if type(body) is not dict or set(body) - {'title', 'security_domain'}:
            raise ValueError('CASE_INPUT_INVALID')
        title = body.get('title')
        if type(title) is not str or not title.strip() or len(title) > 300:
            raise ValueError('CASE_TITLE_REQUIRED')
        if body.get('security_domain', self.domain) != self.domain:
            raise PermissionError('DEPLOYMENT_DOMAIN_MISMATCH')
        operation = 'CREATE_CASE'
        cid = str(uuid.uuid5(uuid.NAMESPACE_URL,
            'ila-eca-case:' + data_digest([self.tenant, actor, operation, idem])))
        fingerprint = data_digest(body)
        with self.store.transaction() as tx:
            old = self.reserve_intake(tx, actor=actor, operation=operation, idem=idem, fingerprint=fingerprint, cid=cid)
            if old is not None:
                case = self.case(tx, cid, actor, {'OWNER'})
                if case['domain'] != self.domain:
                    raise PermissionError('DEPLOYMENT_DOMAIN_MISMATCH')
                return old
            tx.execute('INSERT INTO cloud_cases VALUES(?,?,?,?,?,?,0,NULL)',
                (self.tenant, cid, self.domain, title, actor, now()))
            tx.execute('INSERT INTO cloud_members VALUES(?,?,?,?)', (self.tenant, cid, actor, 'OWNER'))
            self.store.event(tx, self.tenant, cid, None, 'CASE_CREATED', actor, {'title': title})
            result = {'case_id': cid, 'title': title, 'security_domain': self.domain}
            self.finish_intake(tx, actor=actor, operation=operation, idem=idem, result=result)
        return result

    def upload(self, cid, actor, body, idem=None):
        if type(body) is not dict or set(body) - {'name', 'kind', 'content_base64'}:
            raise ValueError('MATERIAL_INPUT_INVALID')
        name, kind = body.get('name'), body.get('kind', 'REQUIREMENT')
        if (type(name) is not str or not name or len(name) > 200 or '/' in name or '\\' in name
                or kind not in {'ENVIRONMENT', 'REQUIREMENT', 'TECHNICAL', 'OBSERVATION'}):
            raise ValueError('MATERIAL_METADATA_INVALID')
        try:
            raw = base64.b64decode(body['content_base64'], validate=True)
            text = raw.decode('utf-8-sig')
        except (ValueError, KeyError, TypeError, UnicodeError):
            raise ValueError('MATERIAL_UTF8_BASE64_REQUIRED') from None
        if not raw or len(raw) > 2 * 1024 * 1024 or '\x00' in text:
            raise ValueError('MATERIAL_SIZE_OR_CONTENT_INVALID')
        # Browser uploads are received documents; they cannot certify an observation.
        if kind == 'OBSERVATION':
            raise PermissionError('OBSERVATION_REQUIRES_TRUSTED_ADAPTER')
        # Internal callers retain a content-derived intake identity. Public HTTP
        # dispatch always requires the browser's retained Idempotency-Key.
        idem = self.intake_key(idem if idem is not None else 'internal-' + data_digest(body))
        operation, fingerprint = 'UPLOAD_MATERIAL:' + cid, data_digest(body)
        mid = str(uuid.uuid5(uuid.NAMESPACE_URL,
            'ila-eca-material:' + data_digest([self.tenant, actor, operation, idem])))
        with self.store.transaction() as tx:
            case = self.case(tx, cid, actor, {'OWNER'}, lock=True)
            if case['domain'] != self.domain:
                raise PermissionError('DEPLOYMENT_DOMAIN_MISMATCH')
            old = self.reserve_intake(tx, actor=actor, operation=operation, idem=idem, fingerprint=fingerprint, cid=cid)
            if old is not None:
                return old
            # Keep this key stable across S3 success/DB rollback. Immutable put
            # can adopt identical bytes without overwriting an earlier version.
            ref = self.objects.put(self.prefix(case) + '/materials/' + mid, raw)
            tx.execute('INSERT INTO cloud_materials VALUES(?,?,?,?,?,?,?,?,?,?,?)',
                (self.tenant, cid, mid, name, kind, ref['sha256'], ref['object_key'], ref['version_id'],
                 len(raw), now(), actor))
            self.store.event(tx, self.tenant, cid, None, 'MATERIAL_RECEIVED', actor, {'material_id': mid, **ref})
            result = {'material_id': mid, 'name': name, 'kind': kind, 'sha256': ref['sha256']}
            self.finish_intake(tx, actor=actor, operation=operation, idem=idem, result=result)
        return result

    def submit(self, cid, actor, body, idem):
        if type(idem) is not str or not re.fullmatch(r'[A-Za-z0-9_-]{8,100}', idem):
            raise ValueError('IDEMPOTENCY_KEY_REQUIRED')
        if set(body) - {'route', 'input', 'materials'} or body.get('route') not in {'G', 'C'}:
            raise ValueError('JOB_REQUEST_INVALID')
        inp, mids = body.get('input'), body.get('materials', [])
        if type(inp) is not dict or type(mids) is not list or not mids:
            raise ValueError('JOB_INPUT_AND_MATERIALS_REQUIRED')
        if any(type(item) is not dict or set(item) != {'material_id', 'sha256'}
               or type(item['material_id']) is not str or not ID.fullmatch(item['material_id'])
               or type(item['sha256']) is not str or not re.fullmatch('[0-9a-f]{64}', item['sha256']) for item in mids):
            raise ValueError('MATERIAL_ID_INVALID')
        if len({item['material_id'] for item in mids}) != len(mids):
            raise ValueError('DUPLICATE_MATERIAL_ID')
        if len(canonical_json(body).encode()) > 512 * 1024:
            raise ValueError('JOB_INPUT_TOO_LARGE')
        fingerprint = data_digest({'case_id': cid, 'body': body})
        with self.store.transaction() as tx:
            case = self.case(tx, cid, actor, {'OWNER'}, lock=True)
            old = tx.one('SELECT * FROM cloud_jobs WHERE tenant=? AND author=? AND idempotency_key=?',
                         (self.tenant, actor, idem))
            if old:
                if old['request_hash'] != fingerprint:
                    raise Conflict('IDEMPOTENCY_KEY_CHANGED_REQUEST')
                job = old
            else:
                reserved=tx.one('SELECT r.repair_id FROM cloud_repair_targets t JOIN cloud_repairs r '
                    'ON r.tenant=t.tenant AND r.repair_id=t.repair_id WHERE r.tenant=? AND r.case_id=?',
                    (self.tenant,cid))
                if reserved:raise Conflict('CASE_CHANGE_EXECUTION_RESERVED')
                if case['head_job_id']:
                    head = tx.one('SELECT status FROM cloud_jobs WHERE tenant=? AND job_id=?',
                                  (self.tenant, case['head_job_id']))
                    if head['status'] in ACTIVE:
                        raise Conflict('CASE_JOB_ALREADY_ACTIVE')
                for item in mids:
                    stored = tx.one('SELECT sha256 FROM cloud_materials WHERE tenant=? AND case_id=? AND material_id=?',
                                    (self.tenant, cid, item['material_id']))
                    if stored is None or stored['sha256'] != item['sha256']:
                        raise PermissionError('MATERIAL_NOT_IN_CASE')
                jid, revision, created = str(uuid.uuid4()), case['revision'] + 1, now()
                tx.execute('INSERT INTO cloud_jobs (tenant,job_id,case_id,route,revision,input_json,material_ids_json,'
                    'request_hash,idempotency_key,author,status,created_at,updated_at,execution_name) '
                    'VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)', (self.tenant, jid, cid, body['route'], revision,
                    canonical_json(inp), canonical_json([item['material_id'] for item in mids]), fingerprint, idem, actor, 'ACCEPTED', created, created, jid))
                tx.execute('UPDATE cloud_cases SET revision=?,head_job_id=? WHERE tenant=? AND case_id=?',
                           (revision, jid, self.tenant, cid))
                self.store.event(tx, self.tenant, cid, jid, 'JOB_ACCEPTED', actor, {'request_hash': fingerprint})
                job = tx.one('SELECT * FROM cloud_jobs WHERE tenant=? AND job_id=?', (self.tenant, jid))
        # Transactional outbox: ACCEPTED persists even when StartExecution result is unknown.
        # Start with the same Standard execution name+input. Never invent a new execution.
        if job['status'] == 'ACCEPTED' and not job['execution_arn']:
            self.start(job['job_id'])
        with self.store.transaction() as tx:
            return self.public_job(self.job(tx, job['job_id'], actor)[0])

    def start(self, jid):
        with self.store.transaction() as tx:
            job, _ = self.job(tx, jid)
        if job['status'] != 'ACCEPTED' or job['execution_arn']:
            return
        try:
            arn = self.starter(jid)
        except Exception:
            # Do not turn network uncertainty into a new execution or inference.
            return
        with self.store.transaction() as tx:
            tx.execute('UPDATE cloud_jobs SET execution_arn=?,updated_at=? WHERE tenant=? AND job_id=?',
                       (arn, now(), self.tenant, jid))

    def approve(self, jid, actor, body):
        if set(body) != {'revision', 'artifact_sha256', 'decision'} or body['decision'] not in {'APPROVED', 'REJECTED'}:
            raise ValueError('APPROVAL_CONTRACT_INVALID')
        if (type(body['revision']) is not int or body['revision'] < 1
                or type(body['artifact_sha256']) is not str
                or not re.fullmatch('[0-9a-f]{64}', body['artifact_sha256'])):
            raise ValueError('APPROVAL_VERSION_AND_HASH_REQUIRED')
        with self.store.transaction() as tx:
            job, case = self.job(tx, jid, actor, {'REVIEWER'}, lock=True)
            if actor == job['author']:
                raise PermissionError('INDEPENDENT_REVIEWER_REQUIRED')
            if (case['head_job_id'] != jid or case['revision'] != body['revision']
                    or job['revision'] != body['revision'] or not job['result_sha256']
                    or job['result_sha256'] != body['artifact_sha256']
                    or data_digest(json.loads(job['manifest_json'])) != job['result_sha256']):
                raise Conflict('APPROVAL_TARGET_IS_STALE_OR_CHANGED')
            old = tx.one('SELECT * FROM cloud_approvals WHERE tenant=? AND job_id=?', (self.tenant, jid))
            if old:
                if old['actor'] != actor or old['decision'] != body['decision']:
                    raise Conflict('APPROVAL_ALREADY_DECIDED')
                return {'status': job['status'], 'approval_id': old['approval_id']}
            if (job['status'] != 'AWAITING_REVIEW' or not job['review_due']
                    or datetime.fromisoformat(job['review_due']) <= datetime.now(timezone.utc)):
                raise Conflict('JOB_NOT_AWAITING_REVIEW')
            approval_id = str(uuid.uuid4())
            tx.execute('INSERT INTO cloud_approvals VALUES(?,?,?,?,?,?,?,?,?)',
                (self.tenant, approval_id, jid, case['case_id'], job['revision'], body['artifact_sha256'],
                 body['decision'], actor, now()))
            tx.execute('UPDATE cloud_jobs SET status=?,updated_at=? WHERE tenant=? AND job_id=?',
                       (body['decision'], now(), self.tenant, jid))
            self.store.event(tx, self.tenant, case['case_id'], jid, 'HUMAN_DECISION', actor, body)
            return {'status': body['decision'], 'approval_id': approval_id}
