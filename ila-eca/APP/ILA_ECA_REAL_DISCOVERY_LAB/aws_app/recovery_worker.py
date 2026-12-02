"""ECS entry for LAB recovery; uses the same AWS cases, objects and workflow.

Operator bootstrap records its AWS identity; it does not impersonate a human
reviewer or manufacture GitLab approval. Model calls are separately reserved.
"""
import argparse
from datetime import datetime,timezone,timedelta
import json
import os
import re
import uuid

from ..core.artifacts import canonical_json,data_digest
from .store import Store,now
from .objects import S3Objects
from .recovery import Registry,Controller,init,safe_error


def binding_from_env():
    value=json.loads(os.environ['ILA_LAB_BINDING_JSON'])
    if (value.get('schema')!='ila.eca.eks-proxy.v1' or not value.get('allowed_case_id')
            or not value.get('run_id') or value.get('model_call_cap')!=2):
        raise PermissionError('EXPLICIT_LAB_RUN_BINDING_REQUIRED')
    # Setup stores these names; the controller consumes the same actual IDs.
    aliases={'inventory_id':'awx_inventory_id','execution_environment_id':'awx_execution_environment_id',
             'credential_id':'awx_credential_id','gitlab_reviewer_ids':'reviewer_ids'}
    for target,source in aliases.items():
        if target not in value:value[target]=value[source]
    if 'repair_template_id' not in value:value['repair_template_id']=value['awx_template_ids'][1]
    return value


def start_repair(client,machine,rid,*,attempt=None):
    inp=canonical_json({'repair_id':rid});name='repair-'+rid
    if attempt is not None:
        if not re.fullmatch(r'preflight-[a-f0-9]{12}',attempt):raise ValueError('RECOVERY_PREFLIGHT_ATTEMPT_INVALID')
        name+='-'+attempt
    try:return client.start_execution(stateMachineArn=machine,name=name,input=inp)['executionArn']
    except client.exceptions.ExecutionAlreadyExists:
        arn=machine.replace(':stateMachine:',':execution:')+':'+name
        old=client.describe_execution(executionArn=arn)
        if old['input']!=inp:raise ValueError('RECOVERY_WORKFLOW_INPUT_CONFLICT')
        return arn


def starter():
    import boto3
    from botocore.config import Config
    client=boto3.client('stepfunctions',region_name='us-east-1',config=Config(
        retries={'total_max_attempts':1},connect_timeout=5,read_timeout=10))
    return lambda rid:start_repair(client,os.environ['STATE_MACHINE_ARN'],rid)


def auto_plan(store,objects,binding,jid):
    with store.transaction() as tx:
        job,case=Store.job(tx,os.environ['ILA_TENANT_ID'],jid)
    if case['case_id']!=binding['allowed_case_id']:raise PermissionError('LAB_CASE_BINDING_CHANGED')
    manifest=json.loads(job['manifest_json'])
    if manifest.get('validation',{}).get('value',{}).get('next_mode')!='PROPOSE_REPAIR':
        return {'status':'NO_SAVED_REPAIR_PROPOSAL'}
    return Registry(store,objects,tenant=os.environ['ILA_TENANT_ID']).create(
        jid,job['author'],'auto-plan-'+jid,starter())


def runtime():
    import boto3
    from botocore.config import Config
    from .eks_transport import EKSProxy
    from ..aws_ai.client import AgentCoreClient
    binding=binding_from_env()
    secrets=boto3.client('secretsmanager',region_name='us-east-1',config=Config(
        retries={'total_max_attempts':1},connect_timeout=5,read_timeout=10))
    allowed={binding['awx_secret_arn'],binding['gitlab_secret_arn']}
    def load(arn):
        if arn not in allowed:raise PermissionError('EXACT_LAB_SECRET_REQUIRED')
        return json.loads(secrets.get_secret_value(SecretId=arn)['SecretString'])
    store=Store.from_env();objects=S3Objects(os.environ['S3_BUCKET'])
    proxy=EKSProxy(binding,secret_provider=load)
    ai=AgentCoreClient(os.environ['AGENTCORE_RUNTIME_ARN'],qualifier=os.environ.get('AGENTCORE_QUALIFIER','DEFAULT'))
    controller=Controller(store,objects,proxy,ai,tenant=os.environ['ILA_TENANT_ID'],binding=binding,
        authorization=json.loads(os.environ.get('ILA_EXPORT_AUTHORIZATION','{}')))
    return controller


def persist_observation(controller,cid,actor,bundle):
    from .eks_observations import material
    raw=canonical_json(material(bundle)).encode()
    mid=str(uuid.uuid5(uuid.NAMESPACE_URL,'aws-eks-observation:'+data_digest([cid,bundle['bundle_sha256']])))
    with controller.store.transaction() as tx:
        case=Store.case(tx,controller.tenant,cid,actor,{'OWNER'},lock=True)
        if case['domain']!='SYNTHETIC_ONLINE':raise PermissionError('CLOSED_DOMAIN_EXPORT_DENIED')
        prior=tx.one('SELECT material_id,sha256 FROM cloud_materials WHERE tenant=? AND case_id=? AND material_id=?',
                     (controller.tenant,cid,mid))
        if prior:
            from hashlib import sha256
            if prior['sha256']!=sha256(raw).hexdigest():raise ValueError('SAVED_OBSERVATION_CONTENT_CHANGED')
            result=prior
        else:
            ref=controller.objects.put(f'tenants/{controller.tenant}/domains/SYNTHETIC_ONLINE/cases/{cid}/materials/{mid}',raw)
            tx.execute('INSERT INTO cloud_materials VALUES(?,?,?,?,?,?,?,?,?,?,?)',
                (controller.tenant,cid,mid,'EKS observed incident.json','OBSERVATION',ref['sha256'],ref['object_key'],
                 ref['version_id'],len(raw),now(),actor))
            Store.event(tx,controller.tenant,cid,None,'TRUSTED_EKS_OBSERVATION','ECS',
                {'material_id':mid,'material':ref,'bundle_sha256':bundle['bundle_sha256'],'captured_at':bundle['captured_at']})
            result={'material_id':mid,'sha256':ref['sha256']}
    evidence=controller.objects.put(f'tenants/{controller.tenant}/domains/SYNTHETIC_ONLINE/cases/{cid}'
            f'/observations/{bundle["bundle_sha256"]}.json',canonical_json(bundle).encode())
    with controller.store.transaction() as tx:
        Store.event(tx,controller.tenant,cid,None,'EKS_RAW_OBSERVATIONS_SAVED','ECS',evidence)
    return result


def bootstrap(controller):
    from .api import build_service
    from .eks_observations import capture
    b=controller.binding
    service=build_service();actor=b['operator_actor']
    if not actor.startswith('arn:aws:iam::000000000000:'):raise PermissionError('VERIFIED_AWS_OPERATOR_REQUIRED')
    case=service.create_case(actor,{'title':'Synthetic AWS incident '+b['run_id']},'case-'+b['run_id'])
    if case['case_id']!=b['allowed_case_id']:raise PermissionError('LAB_CASE_BINDING_CHANGED')
    cid=case['case_id']
    with controller.store.transaction() as tx:
        # A resumed bootstrap adopts the existing request; it never adds a new
        # observation/request identity or consumes another model allowance.
        old=tx.one('SELECT job_id FROM cloud_jobs WHERE tenant=? AND case_id=? ORDER BY revision LIMIT 1',
                   (controller.tenant,cid))
    if old:return {'status':'EXISTING_INCIDENT','case_id':cid,'job_id':old['job_id']}
    bundle=capture(controller.proxy)
    material=persist_observation(controller,cid,actor,bundle)
    stamp=datetime.fromisoformat(bundle['captured_at'].replace('Z','+00:00'))
    incident={'symptom':'The synthetic web service is unavailable according to monitoring. Investigate the supplied observations.',
        'occurred_at':stamp.isoformat(),'window':{'start':(stamp-timedelta(minutes=10)).isoformat(),
         'end':(stamp+timedelta(hours=1)).isoformat()},'targets':[bundle['target_ref']],
        'unknowns':[],'baseline_ref':None,'evidence_selections':[]}
    result=service.submit(cid,actor,{'route':'C','input':{'incident':incident},'materials':[material]},'investigate-'+b['run_id'])
    return {'status':result['status'],'case_id':cid,'job_id':result['job_id']}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--action',choices=['run','read','bootstrap','reconcile','verify','resume-preflight','adopt-preflight','renew-review'],default='run')
    parser.add_argument('--repair-id')
    parser.add_argument('--intent')
    args=parser.parse_args()
    try:
        controller=runtime();init(controller.store)
        if args.action=='bootstrap':result=bootstrap(controller)
        elif args.action=='read':
            from .eks_observations import capture
            b=capture(controller.proxy)
            # Check authenticated, scoped product APIs without launching jobs.
            awx=controller.call('awx','GET','/api/v2/me/')
            gitlab=controller.call('gitlab','GET','/api/v4/user')
            controller.source_files()
            target=controller.target_pin()
            result={'status':'BUSINESS_TRANSPORT_READ_VERIFIED','service_uid':b['service']['metadata']['uid'],
                    'bundle_sha256':b['bundle_sha256'],'awx_scoped_user':bool(awx),'gitlab_user_id':gitlab['id'],
                    'fixed_source_files_verified':True,'target_pin_sha256':data_digest(target)}
        else:
            rid=args.repair_id or os.environ['REPAIR_ID']
            if args.action in {'resume-preflight','adopt-preflight','renew-review'}:
                import boto3
                from botocore.config import Config
                from .recovery_resume import resume_preflight,adopt_preflight_execution
                machine=os.environ['STATE_MACHINE_ARN']
                client=boto3.client('stepfunctions',region_name='us-east-1',config=Config(
                    retries={'total_max_attempts':1},connect_timeout=5,read_timeout=10))
                try:
                    options={'actor':controller.binding['operator_actor'],'intent':args.intent,'state_machine_arn':machine}
                    if args.action=='renew-review':
                        from .recovery_renew import revalidate_saved_plan
                        result=revalidate_saved_plan(controller,rid,starter=lambda target:
                            start_repair(client,machine,target),**options)
                    elif args.action=='resume-preflight':
                        result=resume_preflight(controller,rid,starter=lambda target,suffix:
                            start_repair(client,machine,target,attempt=suffix),**options)
                    else:
                        def describe(arn):
                            try:return client.describe_execution(executionArn=arn)
                            except client.exceptions.ExecutionDoesNotExist:return None
                        result=adopt_preflight_execution(controller,rid,describe=describe,**options)
                finally:client.close()
            elif args.action=='reconcile':controller.reconcile(rid);result=controller.public(rid)
            elif args.action=='verify':controller.verify(rid);result=controller.public(rid)
            else:result=controller.run(rid)
        print(canonical_json(result))
    except Exception as exc:
        print(canonical_json({'status':'STOPPED','error_code':safe_error(exc),'automatic_resend':False}))
        raise SystemExit(1)


if __name__=='__main__':main()
