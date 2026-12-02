"""Offline, reversible state backup. Never connects to AWS.

Stop all legacy writers first: SQLite backup is consistent per database, not an
atomic cross-database checkpoint. Source paths are never modified or removed.
"""
import argparse
import base64
from hashlib import sha256
import json
from pathlib import Path
import shutil
import sqlite3
from contextlib import closing


def digest(raw):
    return sha256(raw).hexdigest()


def safe(root, relative):
    path = root / relative
    resolved = path.resolve()
    if not resolved.is_relative_to(root.resolve()) or path.is_symlink():
        raise ValueError('STATE_PATH_OUTSIDE_ROOT')
    return path


def snapshot(source, destination):
    source, destination = Path(source).resolve(), Path(destination).resolve()
    if not source.is_dir() or destination.exists() or destination.is_relative_to(source):
        raise ValueError('NEW_BACKUP_DIRECTORY_OUTSIDE_SOURCE_REQUIRED')
    transport_manifest = source / 'backup-manifest.json'
    if transport_manifest.exists():
        # A restored bundle includes our transport manifest. Verify it and omit
        # it when backing up again; never overwrite a same-named business file.
        try:
            verify(source)
        except Exception as exc:
            raise ValueError('STATE_RESERVED_MANIFEST_NAME_COLLISION') from exc
    entries = list(source.rglob('*'))
    if any(path.is_symlink() for path in entries):
        raise ValueError('STATE_SYMLINK_REQUIRES_OPERATOR_REVIEW')
    destination.mkdir(parents=True)
    files = []
    for item in sorted(entries):
        if not item.is_file() or item.name.endswith(('-wal', '-shm', '-journal')):
            continue
        relative = item.relative_to(source).as_posix()
        if relative == 'backup-manifest.json':
            continue
        target = safe(destination, relative)
        target.parent.mkdir(parents=True, exist_ok=True)
        with item.open('rb') as handle:
            header = handle.read(16)
        tables = None
        if header == b'SQLite format 3\x00':
            with closing(sqlite3.connect(item.as_uri() + '?mode=ro', uri=True)) as before:
                with closing(sqlite3.connect(target)) as after:
                    before.backup(after)
                    if after.execute('PRAGMA integrity_check').fetchone()[0] != 'ok':
                        raise ValueError('SQLITE_BACKUP_INTEGRITY_FAILED')
                    tables = {}
                    for (table,) in after.execute("SELECT name FROM sqlite_master WHERE type='table'"):
                        quoted = '"' + table.replace('"', '""') + '"'
                        tables[table] = after.execute('SELECT COUNT(*) FROM ' + quoted).fetchone()[0]
        else:
            shutil.copyfile(item, target)
        raw = target.read_bytes()
        files.append({'path': relative, 'sha256': digest(raw), 'size_bytes': len(raw), 'sqlite_tables': tables})
    manifest = {'schema': 'ila.eca.state-backup.v1', 'source': str(source),
                'writers_stopped_required': True, 'files': files}
    (destination / 'backup-manifest.json').write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding='utf-8')
    return manifest


def verify(bundle):
    root = Path(bundle).resolve()
    manifest = json.loads((root / 'backup-manifest.json').read_text('utf-8'))
    if manifest.get('schema') != 'ila.eca.state-backup.v1':
        raise ValueError('BACKUP_SCHEMA_INVALID')
    paths = []
    for entry in manifest['files']:
        path = safe(root, entry['path'])
        if not path.is_file() or path.stat().st_size != entry['size_bytes'] or digest(path.read_bytes()) != entry['sha256']:
            raise ValueError('BACKUP_FILE_CHANGED')
        if entry['path'] in paths:
            raise ValueError('BACKUP_DUPLICATE_PATH')
        paths.append(entry['path'])
        if entry['sqlite_tables'] is not None:
            with closing(sqlite3.connect(path.as_uri() + '?mode=ro', uri=True)) as con:
                if con.execute('PRAGMA integrity_check').fetchone()[0] != 'ok':
                    raise ValueError('SQLITE_BACKUP_INTEGRITY_FAILED')
                for table, count in entry['sqlite_tables'].items():
                    quoted = '"' + table.replace('"', '""') + '"'
                    if con.execute('SELECT COUNT(*) FROM ' + quoted).fetchone()[0] != count:
                        raise ValueError('BACKUP_ROW_COUNT_CHANGED')
    return manifest


def export_rows(path):
    """Lossless SQL values, including BLOBs, with original names/IDs unchanged."""
    with closing(sqlite3.connect(Path(path).resolve().as_uri() + '?mode=ro', uri=True)) as con:
        con.row_factory = sqlite3.Row
        for (table,) in con.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"):
            quoted = '"' + table.replace('"', '""') + '"'
            for index, row in enumerate(con.execute('SELECT * FROM ' + quoted)):
                value = {key: {'sqlite_type': 'blob', 'base64': base64.b64encode(v).decode()} if isinstance(v, bytes)
                         else {'sqlite_type': 'null' if v is None else type(v).__name__, 'value': v}
                         for key, v in dict(row).items()}
                yield table, index, value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    snap = sub.add_parser('snapshot')
    snap.add_argument('--source', required=True)
    snap.add_argument('--output', required=True)
    check = sub.add_parser('verify')
    check.add_argument('--bundle', required=True)
    restore = sub.add_parser('restore-copy')
    restore.add_argument('--bundle', required=True)
    restore.add_argument('--output', required=True)
    args = parser.parse_args()
    if args.command == 'snapshot':
        result = snapshot(args.source, args.output)
    else:
        result = verify(args.bundle)
        if args.command == 'restore-copy':
            output = Path(args.output)
            if output.exists():
                raise ValueError('RESTORE_REQUIRES_NEW_DIRECTORY')
            shutil.copytree(args.bundle, output)
            verify(output)
    print(json.dumps({'status': 'VERIFIED', 'files': len(result['files']), 'aws_calls': 0}))


if __name__ == '__main__':
    main()
