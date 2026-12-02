"""Private Lambda called only by the Step Functions execution role."""
from datetime import datetime, timezone
import os
from .store import Store, now
from ..core.artifacts import data_digest
import json


def perform(store, tenant, event):
    if 'repair_id' in event:
        from .recovery import read_state
        if event.get('action') not in {'repair-status','repair-failed'}:raise ValueError('WORKFLOW_ACTION_INVALID')
        return read_state(store,tenant,event['repair_id'],failed=event['action']=='repair-failed')
    action, jid = event.get('action'), event['job_id']
    if action not in {'status', 'authorize', 'failed'}:
        raise ValueError('WORKFLOW_ACTION_INVALID')
    with store.transaction() as tx:
        job, case = Store.job(tx, tenant, jid, lock=True)
        status = job['status']
        if action == 'failed' and status in {'ACCEPTED', 'RUNNING'}:
            status = 'INTERRUPTED'
        elif status == 'AWAITING_REVIEW' and datetime.fromisoformat(job['review_due']) <= datetime.now(timezone.utc):
            status = 'HOLD'
        if action == 'authorize':
            approval = tx.one('SELECT * FROM cloud_approvals WHERE tenant=? AND job_id=?', (tenant, jid))
            member = tx.one('SELECT role FROM cloud_members WHERE tenant=? AND case_id=? AND actor=?',
                (tenant, case['case_id'], approval['actor'])) if approval else None
            if (status not in {'APPROVED', 'AUTHORIZED_NO_EXECUTION'} or approval is None or approval['decision'] != 'APPROVED'
                    or approval['revision'] != case['revision'] or case['head_job_id'] != jid
                    or approval['artifact_sha256'] != job['result_sha256']
                    or data_digest(json.loads(job['manifest_json'])) != job['result_sha256']
                    or approval['actor'] == job['author'] or not member or member['role'] != 'REVIEWER'):
                status = 'HOLD'
            else:
                status = 'AUTHORIZED_NO_EXECUTION'
        if status != job['status']:
            tx.execute('UPDATE cloud_jobs SET status=?,updated_at=? WHERE tenant=? AND job_id=?',
                       (status, now(), tenant, jid))
            store.event(tx, tenant, case['case_id'], jid, 'WORKFLOW_STATE', 'STEP_FUNCTIONS',
                        {'status': status, 'infrastructure_writes': 0})
        return {'job_id': jid, 'status': status, 'infrastructure_writes': 0}


def handler(event, context):
    return perform(Store.from_env(), os.environ['ILA_TENANT_ID'], event)
