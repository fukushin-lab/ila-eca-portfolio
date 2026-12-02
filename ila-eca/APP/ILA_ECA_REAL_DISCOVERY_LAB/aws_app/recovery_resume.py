"""Explicit operator recovery of a proven pre-model GitLab 404 failure only.

No SDK/provider/model calls are made here. The caller supplies a one-shot
Standard starter and, separately, a read-only execution describer. An uncertain
start is never resent, and model/dispatch reservations are never removed.
"""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timedelta
import json
import re

from ..core.artifacts import canonical_json, data_digest
from .store import Store, now

SCHEMA = 'ila.eca.repair-preflight-resume.v1'
MACHINE = re.compile(r'arn:aws:states:us-east-1:000000000000:stateMachine:([A-Za-z0-9_-]{1,80})')
OPERATOR = re.compile(r'arn:aws:iam::000000000000:(?:user|role)/[A-Za-z0-9+=,.@_/-]{1,500}')
FORBIDDEN_DOCUMENTS = ('model_request', 'model_response', 'model_request_sha256', 'model_response_sha256',
    'manifest', 'manifest_sha256', 'plan', 'validation', 'review', 'review_commit', 'review_branch',
    'publisher_user_id', 'awx_job_id', 'launch_response', 'awx_finished_at', 'target_key',
    'approval_receipt_sha256', 'gitlab_decision', 'verification')


def _identity(controller, rid, actor, intent, state_machine_arn):
    if (not isinstance(actor, str) or not OPERATOR.fullmatch(actor)
            or controller.binding.get('operator_actor') != actor
            or not controller.binding.get('allowed_case_id') or controller.binding.get('model_call_cap') != 2):
        raise PermissionError('PREFLIGHT_RESUME_VERIFIED_OPERATOR_BINDING_REQUIRED')
    if not isinstance(intent, str) or not re.fullmatch(r'[A-Za-z0-9_.:-]{16,200}', intent):
        raise ValueError('PREFLIGHT_RESUME_EXPLICIT_STABLE_INTENT_REQUIRED')
    if not isinstance(rid, str) or not re.fullmatch(r'[a-f0-9-]{36}', rid):
        raise ValueError('PREFLIGHT_RESUME_REPAIR_ID_INVALID')
    match = MACHINE.fullmatch(state_machine_arn) if isinstance(state_machine_arn, str) else None
    if not match: raise PermissionError('PREFLIGHT_RESUME_EXACT_STANDARD_MACHINE_REQUIRED')
    intent_hash = data_digest([SCHEMA, controller.tenant, rid, actor, intent])
    suffix = 'preflight-' + intent_hash[:12]
    execution_name = 'repair-' + rid + '-' + suffix
    execution_arn = state_machine_arn.replace(':stateMachine:', ':execution:') + ':' + execution_name
    return intent_hash, suffix, execution_name, execution_arn


@contextmanager
def _locked(controller, rid, actor):
    with controller.store.transaction() as tx:
        row = tx.one('SELECT * FROM cloud_repairs WHERE tenant=? AND repair_id=?', (controller.tenant, rid))
        if row is None: raise PermissionError('REPAIR_NOT_ACCESSIBLE')
        case = Store.case(tx, controller.tenant, row['case_id'], actor, {'OWNER'}, lock=True)
        if (case['domain'] != 'SYNTHETIC_ONLINE' or row['case_id'] != controller.binding['allowed_case_id']
                or row['author'] != actor):
            raise PermissionError('PREFLIGHT_RESUME_CASE_OR_AUTHOR_BINDING_CHANGED')
        row = tx.one('SELECT * FROM cloud_repairs WHERE tenant=? AND repair_id=?',
                     (controller.tenant, rid), lock=True)
        yield tx, row, json.loads(row['doc_json']), case


def _same_resume(doc, intent_hash, execution_arn):
    saved = doc.get('resume_intent')
    if (not isinstance(saved, dict) or saved.get('schema') != SCHEMA or saved.get('intent_sha256') != intent_hash
            or saved.get('expected_execution_arn') != execution_arn):
        raise PermissionError('PREFLIGHT_RESUME_INTENT_ALREADY_FIXED_OR_CHANGED')
    return saved


def _save(controller, tx, row, doc, event, actor, *, status=None, execution_arn=None):
    tx.execute('UPDATE cloud_repairs SET status=?,doc_json=?,execution_arn=?,updated_at=? WHERE tenant=? AND repair_id=?',
        (status or row['status'], canonical_json(doc), execution_arn or row['execution_arn'], now(), controller.tenant, row['repair_id']))
    Store.event(tx, controller.tenant, row['case_id'], row['parent_job_id'], event, actor,
        {'repair_id': row['repair_id'], 'intent_sha256': doc['resume_intent']['intent_sha256'],
         'execution_name': doc['resume_intent']['execution_name'], 'start_state': doc['resume_intent']['start_state']})


def _result(row, saved, *, starter_called=False):
    return {'repair_id': row['repair_id'], 'repair_status': row['status'],
        'status': 'PREFLIGHT_RESUME_EXECUTION_ADOPTED' if saved.get('execution_arn') else 'PREFLIGHT_RESUME_START_UNKNOWN_WAIT',
        'resume_state': saved['start_state'], 'execution_name': saved['execution_name'],
        'execution_arn': saved.get('execution_arn'), 'starter_called': starter_called,
        'automatic_resend': False, 'model_called_by_resume': False}


def resume_preflight(controller, rid, *, actor, intent, starter, state_machine_arn):
    """Reset only a pre-model 404, then reserve exactly one new Standard start.

    starter(rid, attempt_suffix) returns the exact expected execution ARN. The
    reservation is committed first. Any exception, bad ARN, process crash or
    duplicate call requires read-only adoption; it never retries starter.
    """
    intent_hash, suffix, name, expected_arn = _identity(controller, rid, actor, intent, state_machine_arn)
    with _locked(controller, rid, actor) as (tx, row, doc, case):
        if doc.get('resume_intent') is not None:
            return _result(row, _same_resume(doc, intent_hash, expected_arn))
        if (row['status'] != 'PLAN_UNKNOWN' or doc.get('error_code') != 'GITLAB_HTTP_404'
                or row['manifest_sha256'] is not None
                or any(key in doc and doc[key] is not None for key in FORBIDDEN_DOCUMENTS)):
            raise PermissionError('PREFLIGHT_RESUME_ONLY_UNDISPATCHED_GITLAB_404_ALLOWED')
        try:
            original_deadline = doc.get('workflow_deadline_at')
            deadline = datetime.fromisoformat((original_deadline or doc['created_at']).replace('Z', '+00:00'))
            if original_deadline is None: deadline += timedelta(seconds=3600)
            if deadline.tzinfo is None or deadline <= controller.clock(): raise ValueError()
        except (KeyError, TypeError, ValueError, AttributeError):
            raise PermissionError('PREFLIGHT_RESUME_ORIGINAL_WORKFLOW_DEADLINE_EXPIRED_OR_INVALID') from None
        job = tx.one('SELECT * FROM cloud_jobs WHERE tenant=? AND job_id=?', (controller.tenant, row['parent_job_id']), lock=True)
        if (job is None or job['route'] != 'C' or case['head_job_id'] != row['parent_job_id']
                or case['revision'] != row['parent_revision'] or job['revision'] != row['parent_revision']
                or job['case_id'] != row['case_id'] or job['result_sha256'] != row['parent_result_sha256']):
            raise PermissionError('PREFLIGHT_RESUME_PARENT_NO_LONGER_CURRENT')
        parent = json.loads(job['manifest_json'])
        if (data_digest(parent) != row['parent_result_sha256']
                or parent.get('validation', {}).get('status') != 'GENERATED'
                or parent.get('validation', {}).get('value', {}).get('next_mode') != 'PROPOSE_REPAIR'):
            raise PermissionError('PREFLIGHT_RESUME_VALIDATED_PARENT_REQUIRED')
        claim = tx.one('SELECT * FROM cloud_model_claims WHERE tenant=? AND call_id=?', (controller.tenant, rid + '-plan'), lock=True)
        reservation = tx.one('SELECT * FROM cloud_repair_targets WHERE tenant=? AND repair_id=?', (controller.tenant, rid), lock=True)
        if claim is not None or reservation is not None:
            raise PermissionError('PREFLIGHT_RESUME_MODEL_OR_CHANGE_ALREADY_RESERVED_NO_RESET')
        saved = {'schema': SCHEMA, 'intent_sha256': intent_hash, 'attempt_suffix': suffix, 'execution_name': name,
            'expected_execution_arn': expected_arn, 'operator_actor': actor, 'start_state': 'RESERVED',
            'requested_at': controller.clock().isoformat(), 'previous_status': row['status'],
            'previous_error_code': doc['error_code'], 'previous_execution_arn': row['execution_arn'],
            'previous_workflow_deadline_at': doc.get('workflow_deadline_at')}
        doc['resume_intent'] = saved; doc['error_code'] = None
        _save(controller, tx, row, doc, 'REPAIR_PREFLIGHT_RESUME_RESERVED', actor, status='PLAN_ACCEPTED')
    try:
        actual_arn = starter(rid, suffix)
        if actual_arn != expected_arn: raise ValueError('PREFLIGHT_RESUME_START_RESPONSE_BINDING_CHANGED')
    except Exception:
        with _locked(controller, rid, actor) as (tx, row, doc, _):
            saved = _same_resume(doc, intent_hash, expected_arn)
            if saved.get('execution_arn') is None:
                saved['start_state'] = 'UNKNOWN'; saved['start_error'] = 'STANDARD_START_RESULT_UNKNOWN_NO_RESEND'
                _save(controller, tx, row, doc, 'REPAIR_PREFLIGHT_RESUME_START_UNKNOWN', actor)
            return _result(row, saved, starter_called=True)
    with _locked(controller, rid, actor) as (tx, row, doc, _):
        saved = _same_resume(doc, intent_hash, expected_arn)
        saved.update(start_state='ACKNOWLEDGED', execution_arn=expected_arn)
        _save(controller, tx, row, doc, 'REPAIR_PREFLIGHT_RESUME_STARTED', actor, execution_arn=expected_arn)
        return _result(row, saved, starter_called=True)


def adopt_preflight_execution(controller, rid, *, actor, intent, describe, state_machine_arn):
    """Read one stable execution ARN; adopt it only with exact name and input."""
    intent_hash, _, name, expected_arn = _identity(controller, rid, actor, intent, state_machine_arn)
    with _locked(controller, rid, actor) as (_, row, doc, _):
        saved = _same_resume(doc, intent_hash, expected_arn)
        if saved.get('execution_arn'): return _result(row, saved)
    try: observed = describe(expected_arn)
    except Exception:
        return {'status': 'PREFLIGHT_RESUME_READ_UNAVAILABLE_WAIT', 'execution_name': name,
                'automatic_resend': False, 'starter_called': False, 'model_called_by_resume': False}
    if observed is None:
        return {'status': 'PREFLIGHT_RESUME_EXECUTION_NOT_OBSERVED_WAIT', 'execution_name': name,
                'automatic_resend': False, 'starter_called': False, 'model_called_by_resume': False}
    try: payload = json.loads(observed['input'])
    except (ValueError, TypeError, KeyError): raise PermissionError('PREFLIGHT_RESUME_EXECUTION_INPUT_INVALID') from None
    if (observed.get('executionArn') != expected_arn or observed.get('name') != name
            or observed.get('stateMachineArn') != state_machine_arn or payload != {'repair_id': rid}
            or observed.get('status') not in {'RUNNING', 'SUCCEEDED', 'FAILED', 'TIMED_OUT', 'ABORTED', 'PENDING_REDRIVE'}):
        raise PermissionError('PREFLIGHT_RESUME_EXECUTION_READ_BINDING_CHANGED')
    with _locked(controller, rid, actor) as (tx, row, doc, _):
        saved = _same_resume(doc, intent_hash, expected_arn)
        saved.update(start_state='ADOPTED_BY_READ', execution_arn=expected_arn, observed_execution_status=observed['status'])
        _save(controller, tx, row, doc, 'REPAIR_PREFLIGHT_RESUME_ADOPTED', actor, execution_arn=expected_arn)
        return _result(row, saved)
