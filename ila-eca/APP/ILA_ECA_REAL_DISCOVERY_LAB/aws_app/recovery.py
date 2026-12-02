"""Explicit AWS LAB change review, durable AWX dispatch, independent verification.

An ordinary artifact approval never grants change authority. Human review is
read from GitLab's native individual approvals on a pinned merge request.
All writes to the target are performed by the fixed AWX template, after a
committed reservation. Unknown results retain that reservation without retry.
"""
from __future__ import annotations

import base64
import copy
from datetime import datetime, timezone, timedelta
from hashlib import sha256
import json
import os
import re
import time
from urllib.parse import quote
import uuid

from ..core.artifacts import canonical_json, data_digest
from .store import Store, now

SCHEMA = [
    """CREATE TABLE IF NOT EXISTS cloud_repairs (
      tenant TEXT NOT NULL,repair_id TEXT NOT NULL,case_id TEXT NOT NULL,parent_job_id TEXT NOT NULL,
      parent_revision INTEGER NOT NULL,parent_result_sha256 TEXT NOT NULL,author TEXT NOT NULL,
      status TEXT NOT NULL,manifest_sha256 TEXT,doc_json TEXT NOT NULL,updated_at TEXT NOT NULL,
      execution_arn TEXT,PRIMARY KEY(tenant,repair_id))""",
    """CREATE TABLE IF NOT EXISTS cloud_model_budgets (
      tenant TEXT NOT NULL,case_id TEXT NOT NULL,limit_calls INTEGER NOT NULL,used_calls INTEGER NOT NULL,
      PRIMARY KEY(tenant,case_id))""",
    """CREATE TABLE IF NOT EXISTS cloud_model_claims (
      tenant TEXT NOT NULL,call_id TEXT NOT NULL,case_id TEXT NOT NULL,request_sha256 TEXT NOT NULL,
      state TEXT NOT NULL,created_at TEXT NOT NULL,PRIMARY KEY(tenant,call_id))""",
    """CREATE TABLE IF NOT EXISTS cloud_repair_targets (
      tenant TEXT NOT NULL,target_key TEXT NOT NULL,repair_id TEXT NOT NULL,state TEXT NOT NULL,
      created_at TEXT NOT NULL,PRIMARY KEY(tenant,target_key))""",
]
TERMINAL = {'VERIFIED_RECOVERED','HOLD','UNKNOWN','PLAN_UNKNOWN','FAILED','INTERRUPTED'}
NATIVE_REVIEW = 'GITLAB_NATIVE_APPROVAL'


def native_mr(mr, review, project, *, require_synchronized=False):
    if mr.get('detailed_merge_status') == 'requested_changes':
        raise PermissionError('CHANGE_REVIEW_CHANGES_REQUESTED')
    if require_synchronized and mr.get('detailed_merge_status') in {'checking', 'preparing', 'approvals_syncing'}:
        raise ValueError('GITLAB_REVIEW_SYNCHRONIZING')
    if (mr.get('iid') != review['iid'] or mr.get('state') != 'opened' or mr.get('sha') != review['commit']
            or mr.get('source_branch') != review['branch'] or mr.get('target_branch') != 'main'
            or mr.get('author', {}).get('id') != review['author_user_id']
            or mr.get('source_project_id') != project or mr.get('target_project_id') != project
            or mr.get('draft') is True or mr.get('work_in_progress') is True
            or ((mr.get('diff_refs') or {}).get('head_sha') and mr['diff_refs']['head_sha'] != review['commit'])):
        raise PermissionError('GITLAB_REVIEW_COMMIT_OR_TARGET_CHANGED')


def native_rows(state):
    rows = state.get('approved_by') if isinstance(state, dict) else None
    if (not isinstance(rows, list) or any(not isinstance(row, dict) or not isinstance(row.get('user'), dict)
            or type(row['user'].get('id')) is not int for row in rows)
            or len({row['user']['id'] for row in rows}) != len(rows)):
        raise ValueError('GITLAB_NATIVE_APPROVAL_STATE_INVALID')
    return rows


def native_vote(row, notes, review, manifest, allowed):
    """Canonical *system* notes attest timing when CE omits approved_at.

    Ordinary comments, including former APPROVE_REPAIR commands, are ignored.
    The current approved_by entry remains mandatory authority in either case.
    """
    if not isinstance(notes, list) or len(notes) >= 100:
        raise PermissionError('GITLAB_NATIVE_APPROVAL_HISTORY_INCOMPLETE')
    uid = row['user']['id']; user = row['user']
    if (uid not in allowed or uid == review['author_user_id'] or user.get('state') != 'active'
            or user.get('locked') is True or user.get('bot') is True):
        raise PermissionError('GITLAB_INDEPENDENT_ACTIVE_HUMAN_APPROVAL_REQUIRED')
    actions = [note for note in notes if isinstance(note, dict) and note.get('system') is True
        and note.get('author', {}).get('id') == uid
        and note.get('body') in {'approved this merge request', 'unapproved this merge request'}]
    note = max(actions, key=lambda n: (n['created_at'], n['id'])) if actions else None
    if note and note['body'] == 'unapproved this merge request': raise PermissionError('CHANGE_REVIEW_REVOKED')
    approved_at = row.get('approved_at')
    if approved_at is None:
        if not note or note.get('updated_at') != note.get('created_at'):
            raise PermissionError('GITLAB_NATIVE_APPROVAL_TIME_EVIDENCE_REQUIRED')
        approved_at = note['created_at']
    if (stamp(approved_at) < max(stamp(manifest['created_at']), stamp(review['created_at']))
            or (row.get('sha') is not None and row['sha'] != review['commit'])):
        raise PermissionError('GITLAB_NATIVE_APPROVAL_NOT_FOR_CURRENT_REVIEW')
    for event in notes:
        if (event.get('system') is True and event.get('author', {}).get('id') in allowed
                and event.get('body') in {'requested changes', 'requested changes on this merge request'}
                and stamp(event['created_at']) >= stamp(approved_at)):
            raise PermissionError('CHANGE_REVIEW_CHANGES_REQUESTED')
        if (event.get('system') is True and stamp(event['created_at']) >= stamp(approved_at)
                and re.match(r'^(?:added [0-9]+ commits?\b|force.pushed\b|changed (?:the )?(?:source|target) branch\b)',
                             event.get('body', ''), flags=re.I)):
            raise PermissionError('GITLAB_REVIEW_CHANGED_AFTER_NATIVE_APPROVAL')
    return {'reviewer_id': uid, 'approved_at': approved_at, 'system_note_id': note.get('id') if note else None,
            'approval_row': row, 'system_note': note}


def init(store):
    with store.transaction() as tx:
        for sql in SCHEMA: tx.execute(sql)


def stamp(value):
    parsed = datetime.fromisoformat(value.replace('Z','+00:00'))
    if parsed.tzinfo is None: raise ValueError('REPAIR_TIMEZONE_REQUIRED')
    return parsed


def safe_error(exc):
    value = str(exc) if isinstance(exc,(ValueError,PermissionError)) else type(exc).__name__
    return value if re.fullmatch(r'[A-Za-z0-9_-]{1,160}',value) else type(exc).__name__


def reserve_model(store, tenant, request, *, limit_calls=2, allowed_case=None):
    """A reservation is spent even when dispatch outcome becomes unknown."""
    if type(limit_calls) is not int or not 1 <= limit_calls <= 4:
        raise PermissionError('DEMO_MODEL_BUDGET_INVALID')
    if allowed_case and request['case_id'] != allowed_case:
        raise PermissionError('DEMO_MODEL_CASE_NOT_AUTHORIZED')
    with store.transaction() as tx:
        Store.case(tx,tenant,request['case_id'],lock=True)
        prior = tx.one('SELECT * FROM cloud_model_claims WHERE tenant=? AND call_id=?',
                       (tenant,request['job_id']))
        if prior: raise PermissionError('MODEL_ALREADY_RESERVED_NO_RESEND')
        row = tx.one('SELECT * FROM cloud_model_budgets WHERE tenant=? AND case_id=?',
                     (tenant,request['case_id']),lock=True)
        if row is None:
            tx.execute('INSERT INTO cloud_model_budgets VALUES(?,?,?,0)',(tenant,request['case_id'],limit_calls))
            used=0
        else:
            if row['limit_calls'] != limit_calls: raise PermissionError('MODEL_BUDGET_CHANGE_REQUIRES_REVIEW')
            used=row['used_calls']
        if used >= limit_calls: raise PermissionError('DEMO_MODEL_BUDGET_EXHAUSTED')
        tx.execute('UPDATE cloud_model_budgets SET used_calls=used_calls+1 WHERE tenant=? AND case_id=?',
                   (tenant,request['case_id']))
        tx.execute('INSERT INTO cloud_model_claims VALUES(?,?,?,?,?,?)',
                   (tenant,request['job_id'],request['case_id'],request['request_sha256'],'RESERVED',now()))
        Store.event(tx,tenant,request['case_id'],None,'MODEL_BUDGET_RESERVED','ECS',
                    {'call_id':request['job_id'],'used_calls':used+1,'limit_calls':limit_calls})


class Registry:
    def __init__(self,store,objects,*,tenant):
        self.store,self.objects,self.tenant=store,objects,tenant

    def row(self,rid,*,actor=None,owner=False):
        with self.store.transaction() as tx:
            row=tx.one('SELECT * FROM cloud_repairs WHERE tenant=? AND repair_id=?',(self.tenant,rid))
            if not row: raise PermissionError('REPAIR_NOT_ACCESSIBLE')
            Store.case(tx,self.tenant,row['case_id'],actor,{'OWNER'} if owner else None)
        return row,json.loads(row['doc_json'])

    def public(self,rid,actor=None):
        row,doc=self.row(rid,actor=actor)
        return {k:row[k] for k in ('repair_id','case_id','parent_job_id','parent_revision','status',
                'manifest_sha256','updated_at','execution_arn')} | {
                'review':doc.get('review'),'plan':doc.get('plan'),
                'awx_job_id':doc.get('awx_job_id'),'verification':doc.get('verification'),
                'review_expires_at':doc.get('manifest',{}).get('expires_at'),
                'workflow_deadline_at':doc.get('workflow_deadline_at'),
                'gitlab_decision':doc.get('gitlab_decision'),
                'error_code':doc.get('error_code')}

    def update(self,rid,status,changes=None,*,expected=None):
        with self.store.transaction() as tx:
            row=tx.one('SELECT * FROM cloud_repairs WHERE tenant=? AND repair_id=?',(self.tenant,rid))
            if not row: raise PermissionError('REPAIR_NOT_ACCESSIBLE')
            Store.case(tx,self.tenant,row['case_id'],lock=True)
            row=tx.one('SELECT * FROM cloud_repairs WHERE tenant=? AND repair_id=?',(self.tenant,rid),lock=True)
            if expected is not None and row['status'] not in expected: raise ValueError('REPAIR_STATE_CHANGED')
            doc=json.loads(row['doc_json']);doc.update(changes or {})
            tx.execute('UPDATE cloud_repairs SET status=?,doc_json=?,manifest_sha256=?,updated_at=? '
                       'WHERE tenant=? AND repair_id=?',(status,canonical_json(doc),doc.get('manifest_sha256'),
                        now(),self.tenant,rid))
            Store.event(tx,self.tenant,row['case_id'],row['parent_job_id'],'REPAIR_'+status,'ECS',
                        {'repair_id':rid,'manifest_sha256':doc.get('manifest_sha256'),
                         'error_code':doc.get('error_code')})
        return doc

    def evidence(self,rid,name,value):
        row,_=self.row(rid)
        raw=value if type(value) is bytes else canonical_json(value).encode()
        ref=self.objects.put(f"tenants/{self.tenant}/domains/SYNTHETIC_ONLINE/cases/{row['case_id']}"
                             f"/repairs/{rid}/{sha256(raw).hexdigest()}/{name}",raw)
        with self.store.transaction() as tx:
            Store.event(tx,self.tenant,row['case_id'],row['parent_job_id'],'REPAIR_EVIDENCE','ECS',
                        {'repair_id':rid,'name':name,'object':ref})
        return ref

    def create(self,jid,actor,idem,starter):
        if not re.fullmatch(r'[A-Za-z0-9_-]{8,100}',idem or ''): raise ValueError('IDEMPOTENCY_KEY_REQUIRED')
        rid=str(uuid.uuid5(uuid.NAMESPACE_URL,'aws-lab-repair:'+data_digest([self.tenant,jid,actor,idem])))
        with self.store.transaction() as tx:
            job,case=Store.job(tx,self.tenant,jid,actor,{'OWNER'},lock=True)
            if (case['domain']!='SYNTHETIC_ONLINE' or job['route']!='C' or case['head_job_id']!=jid
                    or case['revision']!=job['revision'] or not job['result_sha256']):
                raise PermissionError('CURRENT_SAVED_C_INVESTIGATION_REQUIRED')
            manifest=json.loads(job['manifest_json'])
            if data_digest(manifest)!=job['result_sha256']: raise ValueError('PARENT_MANIFEST_CHANGED')
            checked=manifest['validation']
            if checked.get('status')!='GENERATED' or checked.get('value',{}).get('next_mode')!='PROPOSE_REPAIR':
                raise PermissionError('VALIDATED_C_REPAIR_PROPOSAL_REQUIRED')
            old=tx.one('SELECT * FROM cloud_repairs WHERE tenant=? AND repair_id=?',(self.tenant,rid))
            if old is None:
                tx.execute('INSERT INTO cloud_repairs VALUES(?,?,?,?,?,?,?,?,?,?,?,NULL)',
                    (self.tenant,rid,case['case_id'],jid,job['revision'],job['result_sha256'],actor,
                     'PLAN_ACCEPTED',None,canonical_json({'created_at':now(),'review_revision':1,
                     'workflow_deadline_at':(datetime.now(timezone.utc)+timedelta(seconds=3600)).isoformat()}),now()))
                Store.event(tx,self.tenant,case['case_id'],jid,'REPAIR_PLAN_ACCEPTED',actor,{'repair_id':rid})
        row,_=self.row(rid)
        if not row['execution_arn'] and row['status']=='PLAN_ACCEPTED':
            arn=starter(rid)
            with self.store.transaction() as tx:
                tx.execute('UPDATE cloud_repairs SET execution_arn=? WHERE tenant=? AND repair_id=?',
                           (arn,self.tenant,rid))
        return self.public(rid,actor)

    def request_execution(self,rid,actor,body):
        row,doc=self.row(rid,actor=actor,owner=True)
        if set(body)!={'manifest_sha256','review_commit'} or body['manifest_sha256']!=row['manifest_sha256'] \
                or body['review_commit']!=doc.get('review',{}).get('commit'):
            raise PermissionError('EXACT_CHANGE_REVIEW_TARGET_REQUIRED')
        if row['status']=='EXECUTION_REQUESTED': return self.public(rid,actor)
        self.update(rid,'EXECUTION_REQUESTED',expected={'AWAITING_CHANGE_REVIEW'})
        # This is a request to READ the human decision, never an approval.
        return self.public(rid,actor)


class Controller(Registry):
    def __init__(self,store,objects,proxy,ai,*,tenant,binding,authorization,clock=None,sleeper=time.sleep):
        super().__init__(store,objects,tenant=tenant)
        self.proxy,self.ai,self.binding,self.authorization=proxy,ai,copy.deepcopy(binding),authorization
        self.clock=clock or (lambda:datetime.now(timezone.utc));self.sleep=sleeper

    def call(self,provider,method,path,body=None,*,evidence_id=None):
        value=self.proxy.product(provider,method,path,body)
        if evidence_id and value.get('transport_operation')=='GITLAB_TREE_BLOB_FILE_READ':
            self.evidence(evidence_id,'gitlab-file-'+sha256(path.encode()).hexdigest()+'.json',{
                'transport_operation':value['transport_operation'],'logical_request':value['logical_request'],
                'transport_receipts':value['transport_receipts']})
        if value['status'] not in {200,201,202}: raise ValueError(provider.upper()+'_HTTP_'+str(value['status']))
        return value['body']

    def parent(self,rid):
        row,doc=self.row(rid)
        with self.store.transaction() as tx:
            job,case=Store.job(tx,self.tenant,row['parent_job_id'],row['author'],{'OWNER'},lock=True)
        if (case['domain']!='SYNTHETIC_ONLINE' or case['head_job_id']!=job['job_id']
                or job['revision']!=case['revision'] or job['revision']!=row['parent_revision']
                or job['result_sha256']!=row['parent_result_sha256']):
            raise PermissionError('CHANGE_PARENT_SUPERSEDED_OR_AUTHORITY_REVOKED')
        manifest=json.loads(job['manifest_json'])
        if data_digest(manifest)!=row['parent_result_sha256']:raise ValueError('PARENT_MANIFEST_CHANGED')
        if manifest['validation']['status']!='GENERATED':raise PermissionError('VALIDATED_PARENT_REQUIRED')
        return row,doc,job,case,manifest

    def source_files(self,rid=None):
        pid=self.binding['gitlab_project_id'];commit=self.binding['scm_commit']
        for name,digest in self.binding['source_files_sha256'].items():
            item=self.call('gitlab','GET',f'/api/v4/projects/{pid}/repository/files/{quote(name,safe="")}?ref={commit}',evidence_id=rid)
            if item.get('commit_id') and not re.fullmatch('[a-f0-9]{40}',item['commit_id']):raise ValueError('SCM_RESPONSE_INVALID')
            if sha256(base64.b64decode(item['content'],validate=True)).hexdigest()!=digest:
                raise PermissionError('FIXED_PLAYBOOK_SOURCE_CHANGED')

    def target_pin(self):
        b=self.binding;tid=b['repair_template_id']
        template=self.call('awx','GET',f'/api/v2/job_templates/{tid}/')
        expected={'id':tid,'project':b['awx_project_id'],'inventory':b['inventory_id'],
                  'execution_environment':b['execution_environment_id'],'playbook':'repair.yml'}
        if any(template.get(k)!=v for k,v in expected.items()) or template.get('ask_variables_on_launch') is not True:
            raise PermissionError('AWX_TEMPLATE_BINDING_CHANGED')
        credentials=self.call('awx','GET',f'/api/v2/job_templates/{tid}/credentials/')['results']
        if [c['id'] for c in credentials]!=[b['credential_id']]:raise PermissionError('AWX_CREDENTIAL_BINDING_CHANGED')
        project=self.call('awx','GET',f"/api/v2/projects/{b['awx_project_id']}/")
        if (project.get('scm_revision')!=b['scm_commit'] or project.get('scm_branch')!=b['scm_commit']
                or project.get('status')!='successful' or project.get('scm_update_on_launch') is True):
            raise PermissionError('AWX_SCM_COMMIT_NOT_PINNED')
        inventory=self.call('awx','GET',f"/api/v2/inventories/{b['inventory_id']}/")
        hosts=self.call('awx','GET',f"/api/v2/inventories/{b['inventory_id']}/hosts/")
        if hosts.get('count')!=1 or [h.get('name') for h in hosts.get('results',[])]!=['localhost']:
            raise PermissionError('AWX_LOCALHOST_INVENTORY_REQUIRED')
        ee=self.call('awx','GET',f"/api/v2/execution_environments/{b['execution_environment_id']}/")
        credential=self.call('awx','GET',f"/api/v2/credentials/{b['credential_id']}/")
        def selected(value,keys):return {k:value.get(k) for k in keys}
        return {'template':selected(template,[*expected,'modified','ask_variables_on_launch','ask_scm_branch_on_launch',
                    'ask_credential_on_launch','survey_enabled']) | {'extra_vars_sha256':data_digest(template.get('extra_vars',''))},
                'project':selected(project,['id','modified','scm_type','scm_url','scm_revision','scm_branch','scm_update_on_launch','allow_override']),
                'inventory':selected(inventory,['id','modified','organization']) | {'hosts_sha256':data_digest([
                    selected(h,['id','name','enabled','variables']) for h in hosts['results']])},
                'execution_environment':selected(ee,['id','modified','image','pull','credential']),
                'credential':selected(credential,['id','modified','credential_type','organization']),
                'credential_expires_at':b['credential_expires_at'],'source_files_sha256':b['source_files_sha256'],
                'scm_commit':b['scm_commit']}

    def plan(self,rid):
        from .eks_observations import capture
        from ..incident.recovery import SCHEMA as CHANGE_SCHEMA,service_projection
        from ..aws_ai.recovery_contract import make_repair_request,validate_repair_response,OPERATION_CONTRACT
        self.update(rid,'PLAN_RUNNING',expected={'PLAN_ACCEPTED'})
        row,doc,job,case,parent=self.parent(rid)
        before=capture(self.proxy);service=before['service']
        if service['metadata']['uid']!=self.binding['demo_service_uid']:raise PermissionError('LAB_SERVICE_UID_CHANGED')
        request_parent=json.loads(job['request_json'])
        facts=request_parent['payload']['loaded_facts']
        if not any(f.get('origin')=='TRUSTED_READ_ADAPTER' and
                   f.get('field',{}).get('value',{}).get('service',{}).get('metadata',{}).get('uid')==service['metadata']['uid']
                   and f['field']['value']['service']['metadata'].get('resourceVersion')==service['metadata']['resourceVersion']
                   for f in facts):raise PermissionError('CURRENT_TRUSTED_SERVICE_FACT_REQUIRED')
        pin=self.target_pin();self.source_files(rid)
        if stamp(pin['credential_expires_at'])<=self.clock()+timedelta(minutes=10):raise PermissionError('AWX_CREDENTIAL_REFRESH_REQUIRED')
        proposal=parent['validation']['value']
        inp={'case_id':case['case_id'],'case_head':job['result_sha256'],'proposal':proposal,
             'hypotheses':proposal['hypotheses'],'facts':facts,
             'operation':{'schema':CHANGE_SCHEMA,'scope':'lab','resource':{'apiVersion':'v1','kind':'Service',
                'cluster_ref':self.binding['cluster'],'namespace':'ila-demo','name':'web','uid':service['metadata']['uid']},
                'before':service_projection(service)},'operation_contract':OPERATION_CONTRACT}
        deadline=stamp(doc['workflow_deadline_at']) if doc.get('workflow_deadline_at') else stamp(doc['created_at'])+timedelta(seconds=3600)
        if deadline<=self.clock():raise PermissionError('CHANGE_WORKFLOW_EXPIRED')
        authorization=copy.deepcopy(self.authorization)
        authorization['expires_at']=min(stamp(authorization['expires_at']),deadline).isoformat()
        request=make_repair_request(job_id=rid+'-plan',case_id=case['case_id'],tenant_id=self.tenant,
                security_domain=case['domain'],revision=job['revision'],authorization=authorization,input_data=inp)
        self.evidence(rid,'request.json',request)
        self.update(rid,'PLAN_RUNNING',{'before':before,'execution_target':pin,'model_request':request})
        if deadline<=self.clock():raise PermissionError('CHANGE_WORKFLOW_EXPIRED')
        reserve_model(self.store,self.tenant,request,limit_calls=self.binding.get('model_call_cap',2),
                      allowed_case=self.binding.get('allowed_case_id'))
        response=self.ai.invoke(request)
        self.evidence(rid,'original-response.json',response)
        checked=validate_repair_response(request,response);self.evidence(rid,'validation.json',checked)
        if checked.get('status')!='GENERATED' or checked.get('value',{}).get('decision')!='PROPOSE':
            self.update(rid,'HOLD',{'error_code':'NO_VALIDATED_CONCRETE_REPAIR','validation':checked});return
        plan=checked['value']
        manifest={'schema':'ila.eca.aws-lab-change-review.v1','repair_id':rid,'case_id':case['case_id'],
                  'revision':1,'parent_job_id':job['job_id'],'parent_revision':job['revision'],
                  'parent_result_sha256':job['result_sha256'],'model_request_sha256':request['request_sha256'],
                  'model_response_sha256':data_digest(response),'evidence_refs':plan['evidence_refs'],
                  'resource':{'cluster':self.binding['cluster'],'namespace':'ila-demo','service':'web',
                    'uid':service['metadata']['uid'],'resource_version':service['metadata']['resourceVersion'],
                    'before_selector':service['spec']['selector'],'after_selector':plan['selector']},
                  'plan':plan,'execution_target':pin,'created_at':now(),
                  'expires_at':min(self.clock()+timedelta(minutes=30),stamp(pin['credential_expires_at'])-timedelta(minutes=2)).isoformat()}
        digest=data_digest(manifest)
        self.evidence(rid,'repair-manifest.json',manifest)
        self.update(rid,'PLAN_VALIDATED',{'plan':plan,'manifest':manifest,'manifest_sha256':digest})
        self.publish(rid)

    def publish(self,rid):
        row,doc=self.row(rid);pid=self.binding['gitlab_project_id']
        user=self.call('gitlab','GET','/api/v4/user')
        if user['id']!=self.binding['gitlab_publisher_user_id'] or user.get('is_admin') or user.get('username')=='root':
            raise PermissionError('DEDICATED_GITLAB_PUBLISHER_REQUIRED')
        branch='ila-recovery/'+rid
        wrapper={'manifest':doc['manifest'],'manifest_sha256':row['manifest_sha256']}
        self.update(rid,'PUBLISH_RESERVED',{'publisher_user_id':user['id'],'review_branch':branch},expected={'PLAN_VALIDATED'})
        commit=self.call('gitlab','POST',f'/api/v4/projects/{pid}/repository/commits',{
            'branch':branch,'start_sha':self.binding['scm_commit'],'commit_message':'Review LAB recovery '+rid,
            'actions':[{'action':'create','file_path':f'reviews/{rid}/manifest.json',
                        'content':canonical_json(wrapper),'encoding':'text'}]})
        if not re.fullmatch('[a-f0-9]{40}',commit.get('id','')):raise ValueError('REVIEW_COMMIT_INVALID')
        self.update(rid,'MR_RESERVED',{'review_commit':commit['id']},expected={'PUBLISH_RESERVED'})
        m=doc['manifest'];resource=m['resource']
        description=(f"Synthetic LAB only. Review revision {m['revision']}.\n\n"
            f"Service: ila-demo/web; UID: {resource['uid']}; resourceVersion: {resource['resource_version']}\n\n"
            f"Before selector: `{canonical_json(resource['before_selector'])}`\n\n"
            f"Proposed selector: `{canonical_json(resource['after_selector'])}`\n\n"
            f"Model rationale: {doc['plan']['reason']}\n\nVerification: {doc['plan']['verification']}\n\n"
            f"Rollback: {doc['plan']['rollback']}\n\nManifest SHA256: `{row['manifest_sha256']}`\n\n"
            f"AWX SCM commit: `{self.binding['scm_commit']}`. Approval does not merge this MR.\n\n"
            "A permitted independent human reviewer must inspect this pinned manifest, then use GitLab's standard Approve button. "
            "Comments do not grant approval. GitLab Free approvals are optional in GitLab; the backend enforces the configured reviewer, "
            "current membership, exact commit and manifest hash before any AWX request.")
        mr=self.call('gitlab','POST',f'/api/v4/projects/{pid}/merge_requests',{
            'source_branch':branch,'target_branch':'main','title':'LAB recovery review '+rid,
            'description':description,'reviewer_ids':self.binding['gitlab_reviewer_ids'],
            'remove_source_branch':False,'squash':False})
        review={'project_id':pid,'iid':mr['iid'],'commit':commit['id'],'branch':branch,
                'author_user_id':user['id'],'mode':NATIVE_REVIEW,'created_at':mr.get('created_at',self.clock().isoformat()),
                'web_url':mr.get('web_url')}
        native_mr(mr,review,pid)
        baseline=self.call('gitlab','GET',f"/api/v4/projects/{pid}/merge_requests/{mr['iid']}/approvals")
        if native_rows(baseline):raise PermissionError('FRESH_NATIVE_REVIEW_ALREADY_APPROVED')
        review['native_baseline_ref']=self.evidence(rid,'review-native-baseline.json',
            {'mode':NATIVE_REVIEW,'mr':mr,'approvals':baseline,'checked_at':self.clock().isoformat()})
        self.evidence(rid,'review-created.json',review)
        self.update(rid,'AWAITING_CHANGE_REVIEW',{'review':review},expected={'MR_RESERVED'})

    def review(self,rid):
        row,doc=self.row(rid);m=doc['manifest'];r=doc['review'];pid=r['project_id']
        if r.get('mode')!=NATIVE_REVIEW or not isinstance(r.get('native_baseline_ref'),dict):
            raise PermissionError('GITLAB_NATIVE_REVIEW_REQUIRED_LEGACY_MODE_HELD')
        if data_digest(m)!=row['manifest_sha256'] or stamp(m['expires_at'])<=self.clock():
            raise PermissionError('CHANGE_MANIFEST_EXPIRED_OR_CHANGED')
        deadline=stamp(doc['workflow_deadline_at']) if doc.get('workflow_deadline_at') else stamp(doc['created_at'])+timedelta(seconds=3600)
        if deadline<=self.clock():raise PermissionError('CHANGE_WORKFLOW_EXPIRED')
        ref=r['native_baseline_ref']
        if not ref.get('object_key','').startswith(f"tenants/{self.tenant}/domains/SYNTHETIC_ONLINE/cases/{row['case_id']}/repairs/{rid}/"):
            raise PermissionError('GITLAB_NATIVE_REVIEW_BASELINE_SCOPE_CHANGED')
        initial=json.loads(self.objects.get(ref))
        native_mr(initial['mr'],r,pid)
        if initial.get('mode')!=NATIVE_REVIEW or native_rows(initial.get('approvals')):
            raise PermissionError('GITLAB_NATIVE_REVIEW_EMPTY_BASELINE_REQUIRED')
        mr_path=f"/api/v4/projects/{pid}/merge_requests/{r['iid']}"
        file_path=f"/api/v4/projects/{pid}/repository/files/{quote('reviews/'+rid+'/manifest.json',safe='')}?ref={r['commit']}"
        notes_path=mr_path+'/notes?per_page=100&sort=desc&order_by=created_at'
        def read_file():
            file=self.call('gitlab','GET',file_path,evidence_id=rid)
            if json.loads(base64.b64decode(file['content'],validate=True))!={'manifest':m,'manifest_sha256':row['manifest_sha256']}:
                raise PermissionError('GITLAB_REVIEW_MANIFEST_CHANGED')
        def membership(uid):
            member=self.call('gitlab','GET',f'/api/v4/projects/{pid}/members/all/{uid}')
            if (member.get('id')!=uid or member.get('access_level',0)<30 or member.get('state')!='active'
                    or member.get('locked') is True or member.get('bot') is True):
                raise PermissionError('GITLAB_REVIEWER_MEMBERSHIP_REVOKED')
            if member.get('expires_at') and member['expires_at']<self.clock().date().isoformat():
                raise PermissionError('GITLAB_REVIEWER_MEMBERSHIP_EXPIRED')
            return member
        mr=self.call('gitlab','GET',mr_path);native_mr(mr,r,pid,require_synchronized=True);read_file()
        state=self.call('gitlab','GET',mr_path+'/approvals');rows=native_rows(state)
        notes=self.call('gitlab','GET',notes_path)
        allowed=self.binding['gitlab_reviewer_ids']
        candidates=[a for a in rows if a['user']['id'] in allowed]
        if not candidates:
            # Canonical standard unapproval is a revocation, while ordinary
            # REJECT_REPAIR/REVOKE_REPAIR comments carry no authority at all.
            if any(n.get('system') is True and n.get('body')=='unapproved this merge request'
                    and n.get('author',{}).get('id') in allowed and stamp(n['created_at'])>=stamp(r['created_at']) for n in notes):
                raise PermissionError('CHANGE_REVIEW_REVOKED')
            if any(n.get('system') is True and n.get('body') in {'requested changes', 'requested changes on this merge request'}
                    and n.get('author',{}).get('id') in allowed and stamp(n['created_at'])>=stamp(r['created_at']) for n in notes):
                raise PermissionError('CHANGE_REVIEW_CHANGES_REQUESTED')
            return None
        chosen=sorted(candidates,key=lambda a:a['user']['id'])[0]
        decision=native_vote(chosen,notes,r,m,allowed);reviewer=decision['reviewer_id']
        member=membership(reviewer)
        # Re-read native state, provider timing evidence, MR head/file and current
        # membership. No comment can bridge a missing/withdrawn native vote.
        final_state=self.call('gitlab','GET',mr_path+'/approvals')
        final_rows=[a for a in native_rows(final_state) if a['user']['id']==reviewer]
        if len(final_rows)!=1:raise PermissionError('CHANGE_REVIEW_REVOKED')
        final_notes=self.call('gitlab','GET',notes_path)
        final_decision=native_vote(final_rows[0],final_notes,r,m,allowed)
        if (final_decision['approved_at']!=decision['approved_at']
                or final_decision['system_note_id']!=decision['system_note_id']):
            raise PermissionError('GITLAB_NATIVE_APPROVAL_CHANGED_DURING_READ')
        final_mr=self.call('gitlab','GET',mr_path);native_mr(final_mr,r,pid,require_synchronized=True);read_file()
        final_member=membership(reviewer)
        receipt={'mode':NATIVE_REVIEW,'mr':final_mr,'approvals':final_state,'decision':final_decision,
                 'member_before':member,'member':final_member,'manifest_sha256':row['manifest_sha256'],
                 'checked_at':self.clock().isoformat(),'human_identity_provider':'GitLab CE native approvals'}
        self.evidence(rid,'human-approval.json',receipt)
        if stamp(m['expires_at'])<=self.clock():raise PermissionError('CHANGE_MANIFEST_EXPIRED_OR_CHANGED')
        if deadline<=self.clock():raise PermissionError('CHANGE_WORKFLOW_EXPIRED')
        return receipt

    def review_tick(self,rid):
        """Reflect GitLab's human decision without a second approval or POST.

        Standard calls this once after its polling wait. A valid decision only
        advances the ledger: execute() re-reads it before any AWX dispatch.
        """
        self.update(rid,'REVIEW_CHECKING',expected={'AWAITING_CHANGE_REVIEW'})
        self.parent(rid)
        receipt=self.review(rid)
        if receipt is None:
            if self.row(rid)[1].get('gitlab_decision'):raise PermissionError('CHANGE_REVIEW_REMOVED')
            self.update(rid,'AWAITING_CHANGE_REVIEW',{'error_code':'HUMAN_APPROVAL_NOT_PRESENT'},
                        expected={'REVIEW_CHECKING'})
            return
        self.update(rid,'EXECUTION_REQUESTED',{'error_code':None,'gitlab_decision':{
            'mode':NATIVE_REVIEW,'reviewer_id':receipt['decision']['reviewer_id'],
            'approved_at':receipt['decision']['approved_at'],'system_note_id':receipt['decision']['system_note_id'],
            'commit':receipt['mr']['sha'],'manifest_sha256':receipt['manifest_sha256'],
            'checked_at':receipt['checked_at'],'receipt_sha256':data_digest(receipt)}},expected={'REVIEW_CHECKING'})

    def execute(self,rid):
        self.update(rid,'EXECUTION_CHECKING',expected={'EXECUTION_REQUESTED'})
        if self.binding.get('execution_enabled') is not True:
            raise PermissionError('LAB_CHANGE_EXECUTION_DISABLED_BY_OPERATOR')
        row,doc,job,case,parent=self.parent(rid)
        approval=self.review(rid)
        if approval is None:
            if doc.get('gitlab_decision'):raise PermissionError('CHANGE_REVIEW_REMOVED')
            self.update(rid,'AWAITING_CHANGE_REVIEW');return
        m=doc['manifest'];resource=m['resource']
        if self.target_pin()!=m['execution_target']:raise PermissionError('AWX_EXECUTION_TARGET_CHANGED')
        self.source_files(rid)
        self.current_target(resource)
        if stamp(self.binding['credential_expires_at'])<=self.clock()+timedelta(minutes=2):
            raise PermissionError('AWX_CREDENTIAL_REFRESH_REQUIRED')
        target_key=data_digest([resource['cluster'],resource['namespace'],resource['uid']])
        with self.store.transaction() as tx:
            head=Store.case(tx,self.tenant,row['case_id'],row['author'],{'OWNER'},lock=True)
            current=tx.one('SELECT * FROM cloud_jobs WHERE tenant=? AND job_id=?',
                           (self.tenant,row['parent_job_id']))
            if (head['head_job_id']!=row['parent_job_id'] or head['revision']!=row['parent_revision']
                    or current['result_sha256']!=row['parent_result_sha256']):
                raise PermissionError('CHANGE_PARENT_SUPERSEDED_OR_AUTHORITY_REVOKED')
            old=tx.one('SELECT * FROM cloud_repair_targets WHERE tenant=? AND target_key=?',(self.tenant,target_key),lock=True)
            if old is not None:raise PermissionError('TARGET_CHANGE_ALREADY_RESERVED_NO_RESEND')
            tx.execute('INSERT INTO cloud_repair_targets VALUES(?,?,?,?,?)',(self.tenant,target_key,rid,'RESERVED',now()))
        self.update(rid,'LAUNCH_RESERVED',{'target_key':target_key,'approval_receipt_sha256':data_digest(approval)},expected={'EXECUTION_CHECKING'})
        # Fresh checks after the committed reservation; the module's JSON Patch
        # also tests UID, RV and prior selector atomically at the target API.
        if self.review(rid) is None:raise PermissionError('HUMAN_APPROVAL_REMOVED')
        self.current_target(resource)
        change={'schema':'ila.eca.eks-service-change.v1',**{k:resource[k] for k in (
            'namespace','service','uid','resource_version','before_selector','after_selector')},'review_manifest_sha256':row['manifest_sha256']}
        extra={'expected_service_uid':resource['uid'],'approved_change':change,
               'ila_execution_id':rid,'ila_manifest_sha256':row['manifest_sha256']}
        self.evidence(rid,'awx-launch-request.json',{'template_id':self.binding['repair_template_id'],'extra_vars':extra})
        result=self.call('awx','POST',f"/api/v2/job_templates/{self.binding['repair_template_id']}/launch/",{'extra_vars':extra})
        jid=result.get('id',result.get('job'))
        if type(jid) is not int or jid<=0:raise ValueError('AWX_LAUNCH_RESULT_UNKNOWN')
        # Preserve the accepted job ID before inspecting ignored fields.
        self.update(rid,'AWX_RUNNING',{'awx_job_id':jid,'launch_response':result},expected={'LAUNCH_RESERVED'})
        if result.get('ignored_fields'):raise ValueError('AWX_IGNORED_REVIEWED_FIELDS')
        self.reconcile(rid)

    def current_target(self,resource):
        service=self.proxy.read_kube('services','web')['body']
        meta=service['metadata']
        if (meta['uid']!=resource['uid'] or meta['resourceVersion']!=resource['resource_version']
                or meta['namespace']!='ila-demo' or meta['name']!='web'
                or service['spec']['selector']!=resource['before_selector']):
            raise PermissionError('REVIEWED_SERVICE_IDENTITY_VERSION_OR_SELECTOR_CHANGED')
        return service

    def reconcile(self,rid,*,max_wait=600):
        row,doc=self.row(rid)
        if not doc.get('awx_job_id'):
            jobs=self.call('awx','GET',f"/api/v2/jobs/?job_template={self.binding['repair_template_id']}&order_by=-id&page_size=100")
            matches=[]
            for job in jobs.get('results',[]):
                extra=job.get('extra_vars',{})
                if isinstance(extra,str):extra=json.loads(extra)
                if extra.get('ila_execution_id')==rid and extra.get('ila_manifest_sha256')==row['manifest_sha256']:matches.append(job)
            if len(matches)!=1:
                self.update(rid,'UNKNOWN',{'error_code':'AWX_DISPATCH_UNKNOWN_NO_RESEND'});return
            doc=self.update(rid,'AWX_RUNNING',{'awx_job_id':matches[0]['id']})
        deadline=time.monotonic()+max_wait
        while True:
            result=self.call('awx','GET',f"/api/v2/jobs/{doc['awx_job_id']}/")
            if result.get('status') not in {'new','pending','waiting','running'}:break
            if time.monotonic()>=deadline:
                self.update(rid,'UNKNOWN',{'error_code':'AWX_JOB_NOT_FINISHED_NO_RESEND'});return
            self.sleep(3)
        self.evidence(rid,'awx-job-result.json',result)
        m=doc['manifest'];pin=m['execution_target']
        if (result.get('status')!='successful' or result.get('job_template')!=self.binding['repair_template_id']
                or result.get('scm_revision')!=pin['scm_commit']
                or any(result.get(k)!=pin['template'][k] for k in ('project','inventory','execution_environment','playbook'))
                or not result.get('finished')):
            self.update(rid,'HOLD',{'error_code':'AWX_JOB_FAILED_OR_EXECUTION_BINDING_CHANGED'});return
        self.update(rid,'AWX_SUCCEEDED',{'awx_finished_at':result['finished']})
        self.verify(rid)

    def verify(self,rid,*,max_wait=90):
        from .eks_observations import capture,verify_recovery
        row,doc=self.row(rid)
        deadline=time.monotonic()+max_wait
        while True:
            after=capture(self.proxy)
            checked=verify_recovery(doc['before'],after,doc['manifest']['resource']['after_selector'],doc['awx_finished_at'])
            self.evidence(rid,'independent-observation.json',after)
            self.evidence(rid,'independent-verification.json',checked)
            if checked['status']!='WAIT' or time.monotonic()>=deadline:break
            self.sleep(10)
        status='VERIFIED_RECOVERED' if checked['status']=='VERIFIED_RECOVERED' else 'HOLD'
        self.update(rid,status,{'verification':checked})
        if status=='VERIFIED_RECOVERED':
            with self.store.transaction() as tx:
                tx.execute('DELETE FROM cloud_repair_targets WHERE tenant=? AND repair_id=?',(self.tenant,rid))

    def run(self,rid):
        row,doc=self.row(rid)
        if row['status'] not in {'PLAN_ACCEPTED','AWAITING_CHANGE_REVIEW','EXECUTION_REQUESTED'}:
            return self.public(rid)
        try:
            if row['status']=='PLAN_ACCEPTED':self.plan(rid)
            elif row['status']=='AWAITING_CHANGE_REVIEW':self.review_tick(rid)
            else:self.execute(rid)
        except Exception as exc:
            # A second task that loses a compare-and-set must not overwrite
            # the task that owns this transition. No external dispatch occurs
            # before the initial transition has been acquired.
            if isinstance(exc,ValueError) and str(exc)=='REPAIR_STATE_CHANGED':
                return self.public(rid)
            current,doc=self.row(rid)
            # Only a failed READ may be checked again. Model/AWX POST unknowns
            # follow the durable stop below and are never automatically resent.
            transient=(not isinstance(exc,PermissionError) and (isinstance(exc,(TimeoutError,ConnectionError,OSError)) or
                       safe_error(exc) in {'GITLAB_HTTP_429','GITLAB_HTTP_500','GITLAB_HTTP_502',
                                          'GITLAB_HTTP_503','GITLAB_HTTP_504','GITLAB_REVIEW_SYNCHRONIZING'} or
                       (isinstance(exc,RuntimeError) and str(exc)=='EKS_READ_FAILED') or
                       type(exc).__name__ in {'TransportError','URLError'}))
            reserved=False
            if current['status']=='EXECUTION_CHECKING' and transient:
                with self.store.transaction() as tx:
                    reserved=tx.one('SELECT repair_id FROM cloud_repair_targets WHERE tenant=? AND repair_id=?',
                                    (self.tenant,rid)) is not None
            if current['status'] in {'REVIEW_CHECKING','EXECUTION_CHECKING'} and transient and not reserved:
                self.update(rid,'AWAITING_CHANGE_REVIEW',{'error_code':'GITLAB_REVIEW_READ_UNAVAILABLE',
                    'review_read_error':safe_error(exc)},expected={current['status']})
                return self.public(rid)
            status='UNKNOWN' if reserved or current['status'] in {'LAUNCH_RESERVED','AWX_RUNNING','AWX_SUCCEEDED'} else \
                   'PLAN_UNKNOWN' if current['status'] in {'PLAN_RUNNING','PUBLISH_RESERVED','MR_RESERVED'} else 'HOLD'
            self.update(rid,status,{'error_code':safe_error(exc)})
        return self.public(rid)


def read_state(store,tenant,rid,*,failed=False):
    registry=Registry(store,None,tenant=tenant)
    row,_=registry.row(rid)
    if failed and row['status']=='REVIEW_CHECKING':
        try:registry.update(rid,'HOLD',{'error_code':'CHANGE_REVIEW_CHECK_INTERRUPTED'},expected={'REVIEW_CHECKING'})
        except ValueError as exc:
            if str(exc)!='REPAIR_STATE_CHANGED':raise
        row,_=registry.row(rid)
    if failed and row['status'] in {'PLAN_RUNNING','PLAN_VALIDATED','PUBLISH_RESERVED','MR_RESERVED',
                                  'EXECUTION_CHECKING','LAUNCH_RESERVED','AWX_RUNNING','AWX_SUCCEEDED'}:
        registry.update(rid,'UNKNOWN',{'error_code':'RECOVERY_TASK_INTERRUPTED_NO_RESEND'},expected={row['status']})
    row,_=registry.row(rid)
    return {'repair_id':rid,'status':row['status'],'reader_dispatches_changes':False}
