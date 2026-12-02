"""New review of an expired, immutable saved plan; never another model request.

Only an explicitly bound operator may request this operation. Original model
bytes, their historical validation, the expired review and model ledger remain
unchanged. A new review is conditional on unchanged current evidence/targets.
"""
from __future__ import annotations

import copy
from datetime import timedelta
from hashlib import sha256
import json
import re
import uuid

from ..core.artifacts import canonical_json, data_digest, parse_json
from .store import Store, now
from .recovery import stamp

SCHEMA = 'ila.eca.saved-plan-review-renewal.v1'
EVIDENCE_NAMES = ('request.json', 'original-response.json', 'validation.json')
DISPATCH_STATES = {'REPAIR_LAUNCH_RESERVED', 'REPAIR_AWX_RUNNING', 'REPAIR_AWX_SUCCEEDED', 'REPAIR_VERIFIED_RECOVERED'}


def _binding(controller, oldrid, actor, intent, machine):
    if (not re.fullmatch(r'arn:aws:iam::000000000000:(?:user|role)/[A-Za-z0-9+=,.@_/-]{1,500}', actor or '')
            or controller.binding.get('operator_actor') != actor or controller.binding.get('model_call_cap') != 2
            or not controller.binding.get('allowed_case_id')):
        raise PermissionError('CACHED_REVIEW_VERIFIED_OPERATOR_BINDING_REQUIRED')
    if not re.fullmatch('[a-f0-9-]{36}', oldrid or '') or not re.fullmatch(r'[A-Za-z0-9_.:-]{16,200}', intent or ''):
        raise ValueError('CACHED_REVIEW_EXPLICIT_STABLE_INTENT_REQUIRED')
    if not re.fullmatch(r'arn:aws:states:us-east-1:000000000000:stateMachine:[A-Za-z0-9_-]{1,80}', machine or ''):
        raise PermissionError('CACHED_REVIEW_EXACT_STANDARD_MACHINE_REQUIRED')
    ih = data_digest([SCHEMA, controller.tenant, oldrid, actor, intent])
    rid = str(uuid.uuid5(uuid.NAMESPACE_URL, SCHEMA + ':' + ih))
    arn = machine.replace(':stateMachine:', ':execution:') + ':repair-' + rid
    return ih, rid, arn


def _rows(controller, tx, oldrid, actor):
    old = tx.one('SELECT * FROM cloud_repairs WHERE tenant=? AND repair_id=?', (controller.tenant, oldrid))
    if old is None: raise PermissionError('REPAIR_NOT_ACCESSIBLE')
    case = Store.case(tx, controller.tenant, old['case_id'], actor, {'OWNER'}, lock=True)
    old = tx.one('SELECT * FROM cloud_repairs WHERE tenant=? AND repair_id=?', (controller.tenant, oldrid), lock=True)
    if old['case_id'] != controller.binding['allowed_case_id'] or old['author'] != actor or case['domain'] != 'SYNTHETIC_ONLINE':
        raise PermissionError('CACHED_REVIEW_CASE_OR_AUTHOR_CHANGED')
    return old, json.loads(old['doc_json']), case


def _guard(controller, tx, old, doc, case):
    m = doc.get('manifest', {})
    if (old['status'] != 'HOLD' or doc.get('error_code') not in {'CHANGE_MANIFEST_EXPIRED_OR_CHANGED', 'CHANGE_WORKFLOW_EXPIRED'}
            or not isinstance(m, dict) or data_digest(m) != old['manifest_sha256']
            or stamp(m['expires_at']) > controller.clock() or m.get('repair_id') != old['repair_id']
            or m.get('case_id') != old['case_id'] or type(m.get('revision')) is not int
            or any(doc.get(key) is not None for key in ('awx_job_id', 'target_key', 'launch_response', 'awx_finished_at'))):
        raise PermissionError('CACHED_REVIEW_ONLY_EXPIRED_UNDISPATCHED_PLAN_ALLOWED')
    if tx.one('SELECT * FROM cloud_repair_targets WHERE tenant=? AND repair_id=?', (controller.tenant, old['repair_id']), lock=True):
        raise PermissionError('CACHED_REVIEW_CHANGE_ALREADY_RESERVED')
    original_request = doc.get('model_request')
    if not isinstance(original_request, dict): raise PermissionError('CACHED_REVIEW_ORIGINAL_REQUEST_REQUIRED')
    claim = tx.one('SELECT * FROM cloud_model_claims WHERE tenant=? AND call_id=?',
        (controller.tenant, old['repair_id'] + '-plan'), lock=True)
    if (not claim or claim['case_id'] != old['case_id']
            or claim['request_sha256'] != original_request.get('request_sha256')):
        raise PermissionError('CACHED_REVIEW_ORIGINAL_MODEL_CLAIM_REQUIRED')
    job = tx.one('SELECT * FROM cloud_jobs WHERE tenant=? AND job_id=?', (controller.tenant, old['parent_job_id']), lock=True)
    if (not job or job['route'] != 'C' or job['case_id'] != old['case_id'] or case['head_job_id'] != job['job_id']
            or case['revision'] != old['parent_revision'] or job['revision'] != old['parent_revision']
            or job['result_sha256'] != old['parent_result_sha256']):
        raise PermissionError('CACHED_REVIEW_PARENT_NO_LONGER_CURRENT')
    parent = json.loads(job['manifest_json'])
    if (data_digest(parent) != old['parent_result_sha256'] or parent.get('validation', {}).get('status') != 'GENERATED'
            or parent.get('validation', {}).get('value', {}).get('next_mode') != 'PROPOSE_REPAIR'):
        raise PermissionError('CACHED_REVIEW_VALIDATED_PARENT_REQUIRED')
    if original_request.get('payload', {}).get('proposal') != parent['validation']['value']:
        raise PermissionError('CACHED_REVIEW_ORIGINAL_PROPOSAL_BINDING_CHANGED')
    events = tx.all('SELECT * FROM cloud_events WHERE tenant=? AND case_id=?', (controller.tenant, old['case_id']))
    refs = {name: {} for name in EVIDENCE_NAMES}
    prefix = f"tenants/{controller.tenant}/domains/SYNTHETIC_ONLINE/cases/{old['case_id']}/repairs/{old['repair_id']}/"
    for event in events:
        payload = json.loads(event['payload_json'])
        if payload.get('repair_id') != old['repair_id']: continue
        if event['event_type'] in DISPATCH_STATES or payload.get('name') == 'awx-launch-request.json':
            raise PermissionError('CACHED_REVIEW_DISPATCH_HISTORY_PRESENT')
        name = payload.get('name')
        if event['event_type'] == 'REPAIR_EVIDENCE' and name in refs:
            ref = payload.get('object', {})
            if (not isinstance(ref, dict) or not ref.get('object_key', '').startswith(prefix)
                    or not ref['object_key'].endswith('/' + name) or not ref.get('version_id')
                    or not re.fullmatch('[a-f0-9]{64}', ref.get('sha256', ''))):
                raise PermissionError('CACHED_REVIEW_SOURCE_REFERENCE_INVALID')
            refs[name][canonical_json(ref)] = ref
    if any(len(found) != 1 for found in refs.values()):
        raise PermissionError('CACHED_REVIEW_ORIGINAL_EVIDENCE_MISSING_OR_AMBIGUOUS')
    return job, {name: next(iter(found.values())) for name, found in refs.items()}


def _read(controller, refs):
    result = {}
    for name, ref in refs.items():
        raw = controller.objects.get(ref)
        if sha256(raw).hexdigest() != ref['sha256']: raise PermissionError('CACHED_REVIEW_SOURCE_HASH_CHANGED')
        result[name] = parse_json(raw.decode('utf-8'), duplicate_error='CACHED_REVIEW_SOURCE_DUPLICATE_KEY',
                                  nonfinite_error='CACHED_REVIEW_SOURCE_NONFINITE')
    return result


def _validate_model(controller, old, doc, evidence):
    from ..aws_ai.recovery_contract import validate_repair_response
    from ..incident.recovery import validate_plan
    request, response, receipt = (evidence[name] for name in EVIDENCE_NAMES)
    m = doc['manifest']; plan = doc.get('plan')
    if (request != doc.get('model_request') or m.get('model_request_sha256') != request.get('request_sha256')
            or m.get('model_response_sha256') != data_digest(response) or plan != m.get('plan')
            or request.get('job_id') != old['repair_id'] + '-plan' or request.get('case_id') != old['case_id']
            or request.get('tenant_id') != controller.tenant or request.get('revision') != old['parent_revision']
            or request.get('payload', {}).get('case_head') != old['parent_result_sha256']):
        raise PermissionError('CACHED_REVIEW_ORIGINAL_MODEL_BINDING_CHANGED')
    # This is historical response verification. The existing validator uses
    # check_expiry=False for the unchanged original consent record; it neither
    # creates a request nor authorizes a new provider/model dispatch.
    checked = validate_repair_response(request, response)
    if (checked != receipt or checked.get('status') != 'GENERATED' or checked.get('value') != plan
            or not isinstance(plan, dict) or plan.get('decision') != 'PROPOSE'):
        raise PermissionError('CACHED_REVIEW_ORIGINAL_VALIDATION_CHANGED')
    if validate_plan(copy.deepcopy(plan), request['payload']) != plan:
        raise PermissionError('CACHED_REVIEW_PURE_VALIDATOR_CHANGED_PLAN')
    if plan['selector'] != m['resource']['after_selector']:
        raise PermissionError('CACHED_REVIEW_SAVED_SELECTOR_CHANGED')
    from ..incident.recovery import service_projection
    operation = request['payload']['operation']; resource = m['resource']
    if (operation['before'] != service_projection(doc['before']['service'])
            or any(operation['resource'].get(k) != resource[v] for k, v in
                [('cluster_ref', 'cluster'), ('namespace', 'namespace'), ('name', 'service'), ('uid', 'uid')])):
        raise PermissionError('CACHED_REVIEW_ORIGINAL_OBSERVATION_BINDING_CHANGED')
    return request, response, plan


def _projection(bundle):
    from .eks_observations import material, _probe_sample, _epoch
    from ..incident.recovery import service_projection
    material(bundle)  # also verifies all unchanged original receipt hashes
    service = bundle['service']; deployment = bundle['deployment']
    selected = deployment.get('spec', {}).get('selector', {}).get('matchLabels', {})
    if not selected: raise PermissionError('CACHED_REVIEW_DEPLOYMENT_SELECTOR_REQUIRED')
    pods = []
    for pod in bundle['pods']['items']:
        meta, status = pod['metadata'], pod.get('status', {})
        if any(meta.get('labels', {}).get(k) != v for k, v in selected.items()): continue
        if (meta.get('deletionTimestamp') or status.get('phase') != 'Running'
                or not any(c.get('type') == 'Ready' and c.get('status') == 'True' for c in status.get('conditions', []))):
            continue
        pods.append({'name': meta['name'], 'namespace': meta['namespace'], 'uid': meta['uid'],
            'labels': meta.get('labels', {}), 'owners': meta.get('ownerReferences', []),
            'podIP': status.get('podIP'), 'podIPs': status.get('podIPs', []), 'spec': pod.get('spec', {})})
    slices = [{'name': s['metadata']['name'], 'namespace': s['metadata']['namespace'], 'uid': s['metadata']['uid'],
        'labels': s['metadata'].get('labels', {}), 'owners': s['metadata'].get('ownerReferences', []),
        'deleting': bool(s['metadata'].get('deletionTimestamp')), 'addressType': s.get('addressType'),
        'endpoints': s.get('endpoints', []), 'ports': s.get('ports', [])} for s in bundle['endpoint_slices']['items']]
    sample_at, sample_value = _probe_sample(bundle['monitoring']['probe'])
    captured = _epoch(bundle['captured_at'])
    if not 0 <= captured - sample_at <= 45: raise PermissionError('CACHED_REVIEW_FRESH_MONITORING_SAMPLE_REQUIRED')
    if not pods: raise PermissionError('CACHED_REVIEW_SELECTED_READY_POD_REQUIRED')
    return {'service': service_projection(service), 'service_rv': service['metadata']['resourceVersion'],
        'deployment': {'uid': deployment['metadata']['uid'], 'namespace': deployment['metadata']['namespace'],
            'name': deployment['metadata']['name'], 'generation': deployment['metadata'].get('generation'),
            'labels': deployment['metadata'].get('labels', {}), 'owners': deployment['metadata'].get('ownerReferences', []),
            'spec': deployment.get('spec'), 'status': {k: deployment.get('status', {}).get(k) for k in
                ('observedGeneration', 'replicas', 'updatedReplicas', 'readyReplicas', 'availableReplicas')}},
        'ready_pods': sorted(pods, key=lambda p: p['uid']), 'endpoint_slices': sorted(slices, key=lambda s: s['uid']),
        'probe_success': sample_value}


def _stable_pin(pin):
    value = copy.deepcopy(pin); value.pop('credential_expires_at', None)
    value['credential'].pop('modified', None)
    return value


def _public(row, doc):
    renew = doc['renew_intent']
    return {'status': renew['phase'], 'repair_id': row['repair_id'], 'repair_status': row['status'],
        'source_repair_id': renew['source_repair_id'], 'execution_arn': renew.get('execution_arn'),
        'model_called': False, 'model_budget_changed': False, 'automatic_resend': False}


def _phase(controller, rid, actor, phase):
    """Update renewal bookkeeping without overwriting a worker's newer state."""
    with controller.store.transaction() as tx:
        row = tx.one('SELECT * FROM cloud_repairs WHERE tenant=? AND repair_id=?', (controller.tenant, rid))
        Store.case(tx, controller.tenant, row['case_id'], actor, {'OWNER'}, lock=True)
        row = tx.one('SELECT * FROM cloud_repairs WHERE tenant=? AND repair_id=?', (controller.tenant, rid), lock=True)
        doc = json.loads(row['doc_json']); doc['renew_intent']['phase'] = phase
        tx.execute('UPDATE cloud_repairs SET doc_json=?,updated_at=? WHERE tenant=? AND repair_id=?',
            (canonical_json(doc), now(), controller.tenant, rid))
        Store.event(tx, controller.tenant, row['case_id'], row['parent_job_id'], 'REPAIR_CACHED_REVIEW_PHASE', actor,
            {'repair_id': rid, 'phase': phase, 'intent_sha256': doc['renew_intent']['intent_sha256']})
        return _public(row, doc)


def revalidate_saved_plan(controller, oldrid, *, actor, intent, starter, state_machine_arn):
    """Publish a newly versioned review of an unchanged historically valid plan."""
    ih, rid, expected_arn = _binding(controller, oldrid, actor, intent, state_machine_arn)
    with controller.store.transaction() as tx:
        old, doc, case = _rows(controller, tx, oldrid, actor)
        existing = tx.one('SELECT * FROM cloud_repairs WHERE tenant=? AND repair_id=?', (controller.tenant, rid), lock=True)
        if existing:
            current = json.loads(existing['doc_json'])
            if current.get('renew_intent', {}).get('intent_sha256') != ih: raise PermissionError('CACHED_REVIEW_INTENT_COLLISION')
            return _public(existing, current)
        _, refs = _guard(controller, tx, old, doc, case)
        source_fingerprint = data_digest(doc)
    evidence = _read(controller, refs)
    request, response, plan = _validate_model(controller, old, doc, evidence)
    from .eks_observations import capture
    fresh = capture(controller.proxy)
    resource = doc['manifest']['resource']; meta = fresh['service']['metadata']
    if (meta['uid'] != resource['uid'] or meta['namespace'] != resource['namespace'] or meta['name'] != resource['service']
            or meta['resourceVersion'] != resource['resource_version']
            or fresh['service']['spec']['selector'] != resource['before_selector']
            or _projection(doc['before']) != _projection(fresh)):
        raise PermissionError('CACHED_REVIEW_OBSERVATION_SEMANTICS_CHANGED')
    pin = controller.target_pin(); controller.source_files()
    if _stable_pin(pin) != _stable_pin(doc['manifest']['execution_target']):
        raise PermissionError('CACHED_REVIEW_EXECUTION_TARGET_CHANGED')
    if stamp(pin['credential_expires_at']) <= controller.clock() + timedelta(minutes=10):
        raise PermissionError('CACHED_REVIEW_FRESH_CREDENTIAL_REQUIRED')
    created = controller.clock(); m = copy.deepcopy(doc['manifest'])
    m.update(repair_id=rid, revision=m['revision'] + 1, created_at=created.isoformat(),
        expires_at=min(created + timedelta(minutes=30), stamp(pin['credential_expires_at']) - timedelta(minutes=2)).isoformat(),
        execution_target=pin, cached_plan_source={'schema': SCHEMA, 'repair_id': oldrid,
            'model_request_sha256': request['request_sha256'], 'model_response_sha256': data_digest(response),
            'raw_provider_response_sha256': response['response_sha256'], 'validation_ref': refs['validation.json'],
            'original_request_ref': refs['request.json'], 'original_response_ref': refs['original-response.json'],
            'fresh_observation_sha256': fresh['bundle_sha256'], 'new_model_invocation': False})
    digest = data_digest(m)
    new_doc = {'created_at': created.isoformat(), 'workflow_deadline_at': (created + timedelta(seconds=3600)).isoformat(),
        'review_revision': m['revision'], 'before': fresh, 'execution_target': pin, 'model_request': request,
        'plan': copy.deepcopy(plan), 'manifest': m, 'manifest_sha256': digest,
        'renew_intent': {'schema': SCHEMA, 'intent_sha256': ih, 'source_repair_id': oldrid,
            'operator_actor': actor, 'phase': 'PUBLISH_RESERVED', 'expected_execution_arn': expected_arn}}
    with controller.store.transaction() as tx:
        current_old, current_doc, case = _rows(controller, tx, oldrid, actor)
        existing = tx.one('SELECT * FROM cloud_repairs WHERE tenant=? AND repair_id=?', (controller.tenant, rid), lock=True)
        if existing: return _public(existing, json.loads(existing['doc_json']))
        _guard(controller, tx, current_old, current_doc, case)
        if data_digest(current_doc) != source_fingerprint: raise PermissionError('CACHED_REVIEW_SOURCE_CHANGED_DURING_READ')
        tx.execute('INSERT INTO cloud_repairs VALUES(?,?,?,?,?,?,?,?,?,?,?,NULL)', (controller.tenant, rid,
            old['case_id'], old['parent_job_id'], old['parent_revision'], old['parent_result_sha256'], actor,
            'PLAN_VALIDATED', digest, canonical_json(new_doc), now()))
        Store.event(tx, controller.tenant, old['case_id'], old['parent_job_id'], 'REPAIR_CACHED_REVIEW_CREATED', actor,
            {'repair_id': rid, 'source_repair_id': oldrid, 'intent_sha256': ih, 'manifest_sha256': digest,
             'model_budget_changed': False})
    try:
        controller.evidence(rid, 'cached-plan-source.json', m['cached_plan_source'])
        controller.evidence(rid, 'renewal-observation.json', fresh)
        controller.evidence(rid, 'repair-manifest.json', m)
        controller.publish(rid)
        row, current_doc = controller.row(rid)
        if row['status'] != 'AWAITING_CHANGE_REVIEW' or not current_doc.get('review'):
            raise ValueError('CACHED_REVIEW_PUBLISH_NOT_ACKNOWLEDGED')
    except Exception:
        return _phase(controller, rid, actor, 'PUBLISH_UNKNOWN_NO_RESEND')
    controller.update(rid, 'AWAITING_CHANGE_REVIEW', {'renew_intent': {
        **current_doc['renew_intent'], 'phase': 'START_RESERVED'}}, expected={'AWAITING_CHANGE_REVIEW'})
    try:
        arn = starter(rid)
        if arn != expected_arn: raise ValueError('CACHED_REVIEW_START_ARN_CHANGED')
    except Exception:
        return _phase(controller, rid, actor, 'START_UNKNOWN_NO_RESEND')
    with controller.store.transaction() as tx:
        Store.case(tx, controller.tenant, old['case_id'], actor, {'OWNER'}, lock=True)
        row = tx.one('SELECT * FROM cloud_repairs WHERE tenant=? AND repair_id=?', (controller.tenant, rid), lock=True)
        current_doc = json.loads(row['doc_json']); current_doc['renew_intent'].update(phase='REVIEW_PUBLISHED_WORKFLOW_STARTED', execution_arn=arn)
        tx.execute('UPDATE cloud_repairs SET doc_json=?,execution_arn=?,updated_at=? WHERE tenant=? AND repair_id=?',
            (canonical_json(current_doc), arn, now(), controller.tenant, rid))
        Store.event(tx, controller.tenant, old['case_id'], old['parent_job_id'], 'REPAIR_CACHED_REVIEW_STARTED', actor,
            {'repair_id': rid, 'source_repair_id': oldrid, 'execution_arn': arn})
        return _public(row, current_doc)
