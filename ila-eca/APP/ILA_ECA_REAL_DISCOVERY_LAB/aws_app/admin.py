"""Operator-invoked business-data commands; no AWS resource construction.

Backups are losslessly archived; old approvals never become cloud authority.
"""
import argparse
import json
import os
from pathlib import Path
import tempfile
from hashlib import sha256
from ..core.artifacts import canonical_json, data_digest
from .store import Store, now
from .objects import S3Objects
from .migration import verify, safe, export_rows


def import_bundle(store, objects, *, tenant, case_id, bundle, actor, synthetic_confirmed=False):
    if not synthetic_confirmed:
        raise PermissionError('EXPLICIT_SYNTHETIC_BACKUP_EXPORT_REQUIRED')
    manifest = verify(bundle)
    import_id = data_digest(manifest)
    with store.transaction() as tx:
        case = Store.case(tx, tenant, case_id, actor, {'OWNER'}, lock=True)
        if case['domain'] != 'SYNTHETIC_ONLINE':
            raise PermissionError('CLOSED_BACKUP_EXPORT_DENIED')
        old = tx.one('SELECT * FROM cloud_legacy_imports WHERE tenant=? AND import_id=?', (tenant, import_id))
        if old:
            if old['case_id'] != case_id:
                raise PermissionError('BACKUP_ALREADY_MAPPED_TO_OTHER_CASE')
            return {'status': 'ALREADY_IMPORTED', 'import_id': import_id}
    prefix = f"tenants/{tenant}/domains/{case['domain']}/cases/{case_id}/legacy/{import_id}"
    refs, rows = {}, []
    for entry in manifest['files']:
        file = safe(Path(bundle).resolve(), entry['path'])
        refs[entry['path']] = objects.put(prefix + '/' + entry['path'], file.read_bytes())
        if entry['sqlite_tables'] is not None:
            for table, index, value in export_rows(file):
                rows.append((entry['path'], table, index, canonical_json(value), data_digest(value)))
    record = {'backup': manifest, 'objects': refs, 'archive_mode': 'LOSSLESS_READ_ONLY_HISTORY',
              'approvals_promoted': False, 'source_modified': False}
    with store.transaction() as tx:
        Store.case(tx, tenant, case_id, actor, {'OWNER'}, lock=True)
        old = tx.one('SELECT case_id FROM cloud_legacy_imports WHERE tenant=? AND import_id=?', (tenant, import_id))
        if old:
            if old['case_id'] != case_id:
                raise PermissionError('BACKUP_ALREADY_MAPPED_TO_OTHER_CASE')
            return {'status': 'ALREADY_IMPORTED', 'import_id': import_id}
        for database, table, index, row, digest in rows:
            tx.execute('INSERT INTO cloud_legacy_rows VALUES(?,?,?,?,?,?,?)',
                       (tenant, import_id, database, table, index, row, digest))
        tx.execute('INSERT INTO cloud_legacy_imports VALUES(?,?,?,?,?)',
                   (tenant, import_id, case_id, canonical_json(record), now()))
        store.event(tx, tenant, case_id, None, 'LEGACY_ARCHIVE_IMPORTED', actor,
                    {'import_id': import_id, 'rows': len(rows), 'approvals_promoted': False})
    return {'status': 'IMPORTED', 'import_id': import_id, 'rows': len(rows)}


def export_bundle(store, objects, *, tenant, import_id, output):
    destination = Path(output)
    if destination.exists():
        raise ValueError('EXPORT_REQUIRES_NEW_DIRECTORY')
    with store.transaction() as tx:
        row = tx.one('SELECT manifest_json FROM cloud_legacy_imports WHERE tenant=? AND import_id=?', (tenant, import_id))
    if row is None:
        raise ValueError('IMPORT_NOT_FOUND')
    record = json.loads(row['manifest_json'])
    destination.mkdir(parents=True)
    for relative, reference in record['objects'].items():
        file = safe(destination, relative)
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(objects.get(reference))
    (destination / 'backup-manifest.json').write_text(json.dumps(record['backup'], ensure_ascii=False, indent=2), encoding='utf-8')
    verify(destination)
    return {'status': 'EXPORTED_VERIFIED', 'files': len(record['objects'])}


def reconcile(store, objects, *, tenant, jid):
    """Read immutable AgentCore receipt only. No invoke/retry API is called."""
    from .worker import Worker
    with store.transaction() as tx:
        job, case = Store.job(tx, tenant, jid)
    if not job['request_json']:
        raise ValueError('NO_RESERVED_AI_REQUEST')
    request = json.loads(job['request_json'])
    key = 'agent-evidence/' + '/'.join([tenant, case['domain'], case['case_id'], jid, request['request_sha256'] + '.json'])
    head = objects.client.head_object(Bucket=objects.bucket, Key=key)
    reference = {'object_key': key, 'version_id': head['VersionId'], 'sha256': head['Metadata']['sha256']}
    receipt = json.loads(objects.get(reference))
    # The runtime sink wraps request identity + raw response for independent audit.
    response = receipt.get('response', receipt)
    return Worker(store, objects, None, tenant=tenant, authorization={}, live_enabled=False).adopt(jid, request, response)


def export_case(store, objects, *, tenant, case_id, output):
    output = Path(output)
    if output.exists():
        raise ValueError('EXPORT_REQUIRES_NEW_DIRECTORY')
    with store.transaction() as tx:
        Store.case(tx, tenant, case_id, lock=True)
        record = {table: tx.all(f'SELECT * FROM {table} WHERE tenant=? AND case_id=?', (tenant, case_id))
                  for table in ('cloud_cases','cloud_members','cloud_materials','cloud_jobs','cloud_approvals','cloud_events','cloud_legacy_imports','cloud_intakes',
                                'cloud_repairs','cloud_model_budgets','cloud_model_claims')}
    output.mkdir(parents=True)
    (output/'ledger.json').write_text(canonical_json(record), encoding='utf-8')
    for material in record['cloud_materials']:
        (output/(material['material_id']+'.material')).write_bytes(objects.get(material))
    for job in record['cloud_jobs']:
        if job['manifest_json']:
            manifest = json.loads(job['manifest_json'])
            if data_digest(manifest) != job['result_sha256'] and job['result_sha256'] is not None:
                raise ValueError('EXPORTED_MANIFEST_CHANGED')
            refs = {'raw.json': manifest['raw_response'], **manifest['artifacts']}
            jobdir = output/job['job_id']
            jobdir.mkdir()
            for name, ref in refs.items():
                (jobdir/name).write_bytes(objects.get(ref))
    # Failed validation can leave a raw response referenced only by an event.
    # External review receipts and dispatch inputs are event objects as well.
    # Preserve their bytes, not just the database reference, before S3 teardown.
    def references(value):
        if isinstance(value, dict):
            if {'object_key','version_id','sha256'} <= value.keys():
                yield value
            for child in value.values():
                yield from references(child)
        elif isinstance(value, list):
            for child in value:
                yield from references(child)
    case = record['cloud_cases'][0]
    allowed_prefix = f"tenants/{tenant}/domains/{case['domain']}/cases/{case_id}/"
    index = {}
    for event in record['cloud_events']:
        for ref in references(json.loads(event['payload_json'])):
            if not ref['object_key'].startswith(allowed_prefix):
                raise PermissionError('EVENT_EVIDENCE_OUTSIDE_CASE')
            identity = data_digest([ref['object_key'],ref['version_id'],ref['sha256']])
            if identity not in index:
                file = output/'evidence-objects'/(identity+'.bin')
                file.parent.mkdir(exist_ok=True)
                file.write_bytes(objects.get(ref))
                index[identity] = {**ref,'local_path':file.relative_to(output).as_posix()}
    (output/'object-index.json').write_text(canonical_json(index),encoding='utf-8')
    return {'status': 'CASE_EXPORTED', 'case_id': case_id,
            'warning': 'CLOUD_NEW_RECORDS_NOT_IMPORTED_INTO_LEGACY_SQLITE'}


def export_notifications(store, objects, *, tenant, output):
    output = Path(output)
    if output.exists():
        raise ValueError('EXPORT_REQUIRES_NEW_DIRECTORY')
    with store.transaction() as tx:
        rows = tx.all('SELECT * FROM cloud_webhooks WHERE tenant=?', (tenant,))
    output.mkdir(parents=True)
    (output/'notifications.json').write_text(canonical_json(rows),encoding='utf-8')
    for row in rows:
        ref = {'object_key':row['object_key'],'version_id':row['version_id'],'sha256':row['payload_sha256']}
        if not ref['object_key'].startswith(f'tenants/{tenant}/webhooks/'):
            raise PermissionError('WEBHOOK_EVIDENCE_OUTSIDE_TENANT')
        (output/(data_digest([row['provider'],row['delivery_id']])+'.body')).write_bytes(objects.get(ref))
    return {'status':'NOTIFICATIONS_EXPORTED','deliveries':len(rows)}


def staged_bundle(objects, *, tenant, prefix, manifest_sha256, destination):
    """Download only this tenant's explicit staging keys, verify before import."""
    import re
    from .migration import safe
    if (not prefix.startswith(f'tenants/{tenant}/migration-in/') or '..' in prefix.split('/')
            or not re.fullmatch(r'[A-Za-z0-9_./-]+', prefix)
            or not re.fullmatch(r'[0-9a-f]{64}', manifest_sha256)):
        raise PermissionError('MIGRATION_STAGING_SCOPE_INVALID')
    prefix = prefix.rstrip('/')
    response = objects.client.get_object(Bucket=objects.bucket, Key=prefix+'/backup-manifest.json')
    try:
        raw = response['Body'].read(4 * 1024 * 1024 + 1)
    finally:
        response['Body'].close()
    if len(raw) > 4 * 1024 * 1024 or sha256(raw).hexdigest() != manifest_sha256:
        raise ValueError('STAGED_MANIFEST_CHANGED')
    manifest = json.loads(raw)
    if manifest.get('schema') != 'ila.eca.state-backup.v1':
        raise ValueError('BACKUP_SCHEMA_INVALID')
    root = Path(destination)
    root.mkdir(parents=True, exist_ok=False)
    (root/'backup-manifest.json').write_bytes(raw)
    for entry in manifest['files']:
        file = safe(root, entry['path'])
        file.parent.mkdir(parents=True, exist_ok=True)
        response = objects.client.get_object(Bucket=objects.bucket, Key=prefix+'/'+entry['path'])
        digest, length = sha256(), 0
        try:
            with file.open('xb') as handle:
                while block := response['Body'].read(1024 * 1024):
                    length += len(block)
                    if length > entry['size_bytes']:
                        raise ValueError('STAGED_FILE_SIZE_CHANGED')
                    digest.update(block)
                    handle.write(block)
        finally:
            response['Body'].close()
        if length != entry['size_bytes'] or digest.hexdigest() != entry['sha256']:
            raise ValueError('STAGED_FILE_CHANGED')
    verify(root)
    return root


def save_export(objects, *, tenant, local_directory, prefix):
    if not prefix.startswith(f'tenants/{tenant}/migration-out/') or '..' in prefix.split('/'):
        raise PermissionError('EXPORT_STAGING_SCOPE_INVALID')
    root = Path(local_directory)
    files = {}
    for path in sorted(root.rglob('*')):
        if path.is_file():
            relative = path.relative_to(root).as_posix()
            files[relative] = objects.put(prefix.rstrip('/')+'/'+relative, path.read_bytes())
    return {'status': 'EXPORT_SAVED', 's3_prefix': prefix, 'files': files}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    sub.add_parser('init-db')
    grant = sub.add_parser('grant-case')
    grant.add_argument('--case-id', required=True)
    grant.add_argument('--issuer', required=True)
    grant.add_argument('--subject', required=True)
    grant.add_argument('--role', choices=['OWNER', 'REVIEWER', 'READER'], required=True)
    imp = sub.add_parser('import-bundle')
    imp.add_argument('--case-id', required=True)
    imp.add_argument('--bundle', required=True)
    imp.add_argument('--owner-actor', required=True, help='Cognito issuer#sub already granted OWNER')
    imp.add_argument('--confirm-synthetic', action='store_true')
    staging = sub.add_parser('import-s3')
    staging.add_argument('--case-id', required=True)
    staging.add_argument('--prefix', required=True)
    staging.add_argument('--manifest-sha256', required=True)
    staging.add_argument('--owner-actor', required=True)
    staging.add_argument('--confirm-synthetic', action='store_true')
    exp = sub.add_parser('export-bundle')
    exp.add_argument('--import-id', required=True)
    exp.add_argument('--output', required=True)
    exp.add_argument('--s3-prefix')
    resume = sub.add_parser('reconcile')
    resume.add_argument('--job-id', required=True)
    start = sub.add_parser('dispatch-accepted')
    start.add_argument('--job-id', required=True)
    evidence = sub.add_parser('export-case')
    evidence.add_argument('--case-id', required=True)
    evidence.add_argument('--output', required=True)
    evidence.add_argument('--s3-prefix')
    notifications = sub.add_parser('export-notifications')
    notifications.add_argument('--output',required=True)
    notifications.add_argument('--s3-prefix')
    external = sub.add_parser('external')
    external.add_argument('--operation', choices=['google-import','read','gitlab-reconcile'], required=True)
    external.add_argument('--case-id')
    external.add_argument('--job-id')
    external.add_argument('--target-id', help='Configured Google file ID or read operation ID')
    external.add_argument('--issuer', required=True)
    external.add_argument('--subject', required=True)
    args = parser.parse_args()
    store, tenant = Store.from_env(), os.environ['ILA_TENANT_ID']
    objects = S3Objects(os.environ['S3_BUCKET'])
    if args.command == 'init-db':
        store.init()
        result = {'status': 'SCHEMA_INITIALIZED'}
    elif args.command == 'grant-case':
        with store.transaction() as tx:
            case = Store.case(tx, tenant, args.case_id, lock=True)
            actor = args.issuer + '#' + args.subject
            if args.role == 'REVIEWER' and actor == case['author']:
                raise PermissionError('CASE_AUTHOR_CANNOT_BE_REVIEWER')
            tx.execute('INSERT INTO cloud_members VALUES(?,?,?,?) ON CONFLICT (tenant,case_id,actor) '
                       'DO UPDATE SET role=excluded.role', (tenant, args.case_id, actor, args.role))
            store.event(tx, tenant, args.case_id, None, 'MEMBERSHIP_CHANGED', 'OPERATOR', {'actor': actor, 'role': args.role})
        result = {'status': 'MEMBERSHIP_GRANTED'}
    elif args.command == 'import-bundle':
        result = import_bundle(store, objects, tenant=tenant, case_id=args.case_id, bundle=args.bundle,
                               actor=args.owner_actor, synthetic_confirmed=args.confirm_synthetic)
    elif args.command == 'export-bundle':
        result = export_bundle(store, objects, tenant=tenant, import_id=args.import_id, output=args.output)
        if args.s3_prefix:
            result = save_export(objects, tenant=tenant, local_directory=args.output, prefix=args.s3_prefix)
    elif args.command == 'import-s3':
        if not args.confirm_synthetic:
            raise PermissionError('EXPLICIT_SYNTHETIC_BACKUP_EXPORT_REQUIRED')
        with tempfile.TemporaryDirectory() as scratch:
            bundle = staged_bundle(objects, tenant=tenant, prefix=args.prefix,
                                   manifest_sha256=args.manifest_sha256, destination=Path(scratch)/'bundle')
            result = import_bundle(store, objects, tenant=tenant, case_id=args.case_id, bundle=bundle,
                                   actor=args.owner_actor, synthetic_confirmed=True)
    elif args.command == 'reconcile':
        result = reconcile(store, objects, tenant=tenant, jid=args.job_id)
    elif args.command == 'dispatch-accepted':
        from .api import build_service
        build_service().start(args.job_id)
        result = {'status': 'EXISTING_EXECUTION_NAME_DISPATCHED', 'job_id': args.job_id}
    elif args.command == 'external':
        from .auth import CloudPrincipal
        from .external import ExternalAdapters
        from .service import Service
        principal = CloudPrincipal(args.subject, args.issuer)
        service = Service(store, objects, None, tenant=tenant)
        adapters = ExternalAdapters.from_env()
        if args.operation == 'google-import':
            result = adapters.import_google(service, principal, args.case_id, args.target_id)
        elif args.operation == 'read':
            result = adapters.read_material(service, principal, args.case_id, args.target_id)
        else:
            result = adapters.reconcile_gitlab(service, principal, args.job_id)
    elif args.command == 'export-notifications':
        result = export_notifications(store,objects,tenant=tenant,output=args.output)
        if args.s3_prefix:
            result = save_export(objects,tenant=tenant,local_directory=args.output,prefix=args.s3_prefix)
    else:
        result = export_case(store, objects, tenant=tenant, case_id=args.case_id, output=args.output)
        if args.s3_prefix:
            result = save_export(objects, tenant=tenant, local_directory=args.output, prefix=args.s3_prefix)
    print(canonical_json(result))


if __name__ == '__main__':
    main()
