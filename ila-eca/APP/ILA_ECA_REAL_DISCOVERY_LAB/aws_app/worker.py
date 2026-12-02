"""One Fargate job: business reservation -> AI -> deterministic checks -> storage.

No retry or takeover of RUNNING jobs. Explicit reconciliation can adopt an
already persisted AgentCore receipt; it never invokes inference again.
"""
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
import os
import uuid

from ..core.artifacts import canonical_json, data_digest
from .store import Store, now


class Worker:
    def __init__(self, store, objects, ai, *, tenant, authorization, live_enabled=False,
                 before_invoke=None,max_output_tokens=32768):
        self.store, self.objects, self.ai = store, objects, ai
        self.tenant, self.authorization, self.live_enabled = tenant, authorization, live_enabled
        self.before_invoke,self.max_output_tokens=before_invoke,max_output_tokens

    def run(self, jid):
        claim = str(uuid.uuid4())
        with self.store.transaction() as tx:
            job, case = Store.job(tx, self.tenant, jid, lock=True)
            if job['status'] != 'ACCEPTED':
                return {'status': job['status'], 'inference_resubmitted': False}
            if case['head_job_id'] != jid or case['revision'] != job['revision']:
                raise ValueError('JOB_REVISION_NO_LONGER_CURRENT')
            # Queueing does not freeze a user's authority after revocation.
            try:
                Store.case(tx, self.tenant, job['case_id'], job['author'], {'OWNER'})
            except PermissionError:
                tx.execute('UPDATE cloud_jobs SET status=?,error_code=?,updated_at=? WHERE tenant=? AND job_id=?',
                           ('HOLD', 'JOB_AUTHOR_AUTHORITY_REVOKED', now(), self.tenant, jid))
                self.store.event(tx, self.tenant, case['case_id'], jid, 'JOB_HELD_NO_RESEND', 'ECS',
                                 {'error_code': 'JOB_AUTHOR_AUTHORITY_REVOKED'})
                return {'status': 'HOLD', 'inference_resubmitted': False}
            tx.execute('UPDATE cloud_jobs SET status=?,claim_id=?,updated_at=? WHERE tenant=? AND job_id=?',
                       ('RUNNING', claim, now(), self.tenant, jid))
            self.store.event(tx, self.tenant, case['case_id'], jid, 'WORKER_CLAIMED', 'ECS', {'claim_id': claim})
        prefix = f"tenants/{self.tenant}/domains/{case['domain']}/cases/{case['case_id']}/jobs/{jid}"
        try:
            if not self.live_enabled:
                raise PermissionError('LIVE_MODEL_DISABLED_BY_OPERATOR')
            if case['domain'] != 'SYNTHETIC_ONLINE':
                raise PermissionError('CLOSED_DOMAIN_EXPORT_DENIED')
            from ..aws_ai.contract import make_request
            packet = self.packet(job, case)
            request = make_request(job_id=jid, case_id=case['case_id'], tenant_id=self.tenant,
                security_domain=case['domain'], route=job['route'], input_data=packet,
                revision=job['revision'], authorization=self.authorization,max_output_tokens=self.max_output_tokens)
            request_ref = self.objects.put(prefix + '/request.json', canonical_json(request).encode())
            with self.store.transaction() as tx:
                current, _ = Store.job(tx, self.tenant, jid, lock=True)
                if current['claim_id'] != claim or current['status'] != 'RUNNING':
                    raise ValueError('WORKER_CLAIM_CHANGED')
                tx.execute('UPDATE cloud_jobs SET request_json=?,updated_at=? WHERE tenant=? AND job_id=?',
                           (canonical_json(request), now(), self.tenant, jid))
                self.store.event(tx, self.tenant, case['case_id'], jid, 'AI_DISPATCH_RESERVED', 'ECS', request_ref)
            if self.before_invoke:self.before_invoke(request)
            response = self.ai.invoke(request)
            return self.adopt(jid, request, response, claim=claim)
        except Exception as exc:
            # Exception messages can contain private provider content; use safe codes only.
            code = str(exc) if isinstance(exc, (ValueError, PermissionError)) else type(exc).__name__
            if not code.replace('_', '').replace('-', '').isalnum() or len(code) > 160:
                code = type(exc).__name__
            with self.store.transaction() as tx:
                current, _ = Store.job(tx, self.tenant, jid, lock=True)
                if current['claim_id'] == claim and current['status'] == 'RUNNING':
                    tx.execute('UPDATE cloud_jobs SET status=?,error_code=?,updated_at=? WHERE tenant=? AND job_id=?',
                               ('HOLD', code, now(), self.tenant, jid))
                    self.store.event(tx, self.tenant, case['case_id'], jid, 'JOB_HELD_NO_RESEND', 'ECS', {'error_code': code})
            return {'status': 'HOLD', 'error_code': code, 'inference_resubmitted': False}

    def packet(self, job, case):
        from ..aws_ai.validation import build_incident_context
        inp = json.loads(job['input_json'])
        with self.store.transaction() as tx:
            materials = []
            # Additional documents extend a route's source history. Earlier
            # referenced Fact IDs cannot disappear when only new files are chosen.
            ancestors = tx.all('SELECT material_ids_json FROM cloud_jobs WHERE tenant=? AND case_id=? '
                               'AND route=? AND revision<? ORDER BY revision',
                               (self.tenant, case['case_id'], job['route'], job['revision']))
            mids = list(dict.fromkeys([mid for row in [*ancestors, job]
                                      for mid in json.loads(row['material_ids_json'])]))
            for mid in mids:
                material = tx.one('SELECT * FROM cloud_materials WHERE tenant=? AND case_id=? AND material_id=?',
                                  (self.tenant, case['case_id'], mid))
                if material is None:
                    raise ValueError('JOB_MATERIAL_MISSING')
                materials.append(material)
            prior = tx.one('SELECT * FROM cloud_jobs WHERE tenant=? AND case_id=? AND route=? AND revision<? '
                          'AND result_sha256 IS NOT NULL ORDER BY revision DESC LIMIT 1',
                          (self.tenant, case['case_id'], job['route'], job['revision']))
        documents = []
        for material in materials:
            raw = self.objects.get(material)
            text = raw.decode('utf-8-sig')
            try:
                from ..core.artifacts import parse_json
                content = parse_json(text, duplicate_error='MATERIAL_DUPLICATE_KEY', nonfinite_error='MATERIAL_NONFINITE_JSON')
            except ValueError:
                # Text documents remain complete original text. No inferred facts.
                content = {'text': text}
            documents.append((material, content))
        previous = None
        if prior:
            manifest = json.loads(prior['manifest_json'])
            if data_digest(manifest) != prior['result_sha256']:
                raise ValueError('PRIOR_ARTIFACT_MANIFEST_CHANGED')
            key = 'design.json' if job['route'] == 'G' else 'incident.json'
            previous = json.loads(self.objects.get(manifest['artifacts'][key]))['proposal']
        if job['route'] == 'G':
            if set(inp) - {'task', 'stage'}:
                raise ValueError('G_INPUT_FIELDS_INVALID')
            sources = [{'id': material['material_id'], 'kind': 'TECHNICAL_REFERENCE' if material['kind'] == 'TECHNICAL' else material['kind'], 'content': content,
                        'sensitive_pointers': []} for material, content in documents]
            return {'task': inp.get('task'), 'stage': inp.get('stage', 'DRAFT'),
                    'sources': sources, 'previous_proposal': previous}
        if set(inp) != {'incident'} or type(inp['incident']) is not dict:
            raise ValueError('C_INCIDENT_INPUT_REQUIRED')
        incident = inp['incident']
        from ..core.cases import timestamp
        if (set(incident) != {'symptom','occurred_at','window','targets','unknowns','baseline_ref','evidence_selections'}
                or type(incident['symptom']) is not str or not incident['symptom'].strip()
                or type(incident['targets']) is not list or not incident['targets']
                or any(type(target) is not str or not target for target in incident['targets'])
                or type(incident['unknowns']) is not list or type(incident['window']) is not dict
                or set(incident['window']) != {'start','end'}
                or incident['evidence_selections'] != []):
            raise ValueError('INCIDENT_INPUT_INVALID')
        timestamp(incident['occurred_at'])
        if timestamp(incident['window']['start']) > timestamp(incident['window']['end']):
            raise ValueError('INCIDENT_WINDOW_INVALID')
        facts = []
        for material, content in documents:
            observed = material['kind'] == 'OBSERVATION'
            if observed and (type(content) is not dict or content.get('state') != 'OBSERVED'
                             or not content.get('target_ref') or 'values' not in content):
                raise ValueError('TRUSTED_OBSERVATION_RECEIPT_INVALID')
            observed_at = content['observed_at'] if observed else material['created_at']
            field = {'path': '/values' if observed else '', 'state': 'OBSERVED',
                     'value': content['values'] if observed else content}
            meaning = {'scope': case['case_id'], 'subject_ref': content['target_ref'] if observed else 'document:' + material['material_id'],
                       'source': material['name'], 'path': field['path'], 'field': field,
                       'observed_at': observed_at,
                       'conditions': {}, 'basis_type': 'OBSERVATION' if observed else 'REFERENCE',
                       'coverage': content.get('coverage', 'Supplied document only') if type(content) is dict else 'Supplied document only',
                       'observation_time_basis': 'SOURCE_REPORTED' if observed else 'REFERENCE_RECEIPT_NOT_RUNTIME_OBSERVATION',
                       'acquisition_state': 'OBSERVED'}
            facts.append({'fact_ref': 'F' + data_digest(meaning)[:24], **meaning,
                'evidence_id': material['material_id'], 'field_state': 'OBSERVED',
                'source_capture_at': material['created_at'], 'within_incident_window': (
                    timestamp(incident['window']['start']) <= timestamp(observed_at) <= timestamp(incident['window']['end']) if observed else False),
                'origin': 'TRUSTED_READ_ADAPTER' if observed else 'RECEIVED_DOCUMENT',
                'receipt_trust': 'ORIGINAL_HASH_VERIFIED', 'record_sha256': material['sha256']})
        operations = []
        if os.environ.get('ILA_EXTERNAL_POLICY_JSON') or os.environ.get('ILA_EXTERNAL_POLICY'):
            from .external import ExternalAdapters
            external = ExternalAdapters.from_env()
            if external.policy['tenant'] != self.tenant or external.policy['domain'] != case['domain']:
                raise PermissionError('EXTERNAL_DEPLOYMENT_SCOPE_MISMATCH')
            operations = external.build_catalog(case['case_id'])
        return build_incident_context(case_id=case['case_id'], incident=incident, facts=facts,
            hypotheses=(previous or {}).get('hypotheses', []), retired=(previous or {}).get('retired', []), operations=operations)

    def adopt(self, jid, request, response, *, claim=None):
        from ..aws_ai.validation import validate_result, render_artifacts
        with self.store.transaction() as tx:
            job, case = Store.job(tx, self.tenant, jid)
        if job['request_json'] != canonical_json(request):
            raise ValueError('AI_REQUEST_NOT_DURABLY_RESERVED')
        if job['status'] not in {'RUNNING', 'HOLD', 'INTERRUPTED'}:
            return {'status': job['status'], 'inference_resubmitted': False}
        prefix = f"tenants/{self.tenant}/domains/{case['domain']}/cases/{case['case_id']}/jobs/{jid}"
        # Content-addressed attempt subdirectory allows explicit reconciliation to
        # adopt receipts without overwriting a prior evidence object.
        adoption = prefix + '/receipts/' + data_digest(response)
        response_ref = self.objects.put(adoption + '/raw.json', canonical_json(response).encode())
        with self.store.transaction() as tx:
            self.store.event(tx, self.tenant, case['case_id'], jid, 'AI_RAW_RESPONSE_RECEIVED', 'ECS', response_ref)
        validated = validate_result(request, response)
        artifact_refs = {}
        if validated['status'] == 'GENERATED':
            for name, raw in render_artifacts(request, validated).items():
                artifact_refs[name] = self.objects.put(adoption + '/' + name, raw)
        manifest = {'schema': 'ila.eca.artifact-manifest.v1', 'job_id': jid, 'case_id': case['case_id'],
                    'revision': job['revision'], 'request_sha256': request['request_sha256'],
                    'raw_response': response_ref, 'validation': validated, 'artifacts': artifact_refs}
        manifest_sha = data_digest(manifest)
        # Manifest itself preserved in S3 and DB, hashed independently of object metadata.
        self.objects.put(adoption + '/manifest.json', canonical_json(manifest).encode())
        with self.store.transaction() as tx:
            current, head = Store.job(tx, self.tenant, jid, lock=True)
            if (claim is not None and current['claim_id'] != claim) or current['status'] not in {'RUNNING', 'HOLD', 'INTERRUPTED'}:
                raise ValueError('WORKER_CLAIM_CHANGED')
            if head['head_job_id'] != jid or head['revision'] != request['revision']:
                raise ValueError('ADOPTION_TARGET_SUPERSEDED')
            status = 'AWAITING_REVIEW' if validated['status'] == 'GENERATED' else 'HOLD'
            due = (datetime.now(timezone.utc) + timedelta(minutes=20)).isoformat()
            tx.execute('UPDATE cloud_jobs SET status=?,result_sha256=?,manifest_json=?,error_code=?,review_due=?,updated_at=? '
                'WHERE tenant=? AND job_id=?', (status, manifest_sha if artifact_refs else None,
                canonical_json(manifest), validated['error_code'], due, now(), self.tenant, jid))
            self.store.event(tx, self.tenant, case['case_id'], jid, 'AI_RESULT_STORED', 'ECS',
                             {'manifest_sha256': manifest_sha, 'status': status})
        return {'status': status, 'result_sha256': manifest_sha, 'inference_resubmitted': False}


def main():
    from .objects import S3Objects
    from ..aws_ai.client import AgentCoreClient
    store=Store.from_env();binding=json.loads(os.environ.get('ILA_LAB_BINDING_JSON','null'))
    gate=None
    if binding:
        from .recovery import reserve_model
        gate=lambda req:reserve_model(store,os.environ['ILA_TENANT_ID'],req,
             limit_calls=binding['model_call_cap'],allowed_case=binding['allowed_case_id'])
    worker = Worker(store, S3Objects(os.environ['S3_BUCKET']),
        AgentCoreClient(os.environ['AGENTCORE_RUNTIME_ARN'], qualifier=os.environ.get('AGENTCORE_QUALIFIER', 'DEFAULT')), tenant=os.environ['ILA_TENANT_ID'],
        authorization=json.loads(os.environ.get('ILA_EXPORT_AUTHORIZATION', '{}')),
        live_enabled=os.environ.get('ILA_ENABLE_LIVE_MODEL') == 'true',before_invoke=gate,
        max_output_tokens=8192 if binding else 32768)
    result = worker.run(os.environ['JOB_ID'])
    if binding and result['status']=='AWAITING_REVIEW' and binding.get('auto_plan') is True:
        from .recovery_worker import auto_plan
        auto_plan(store,worker.objects,binding,os.environ['JOB_ID'])
    print(canonical_json({'job_id': os.environ['JOB_ID'], 'status': result['status']}))


if __name__ == '__main__':
    main()
