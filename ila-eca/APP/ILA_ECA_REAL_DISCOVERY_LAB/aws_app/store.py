"""Native PostgreSQL business ledger; SQLite is an injected local test backend.

Case-head locks serialize revisions and approvals. A durable RUNNING claim is
committed before inference. Never lease/reclaim it automatically: a crashed
worker can have incurred model charges. Objects are immutable and referenced
only after database commit; orphan objects are safe to inventory and remove.
"""
from contextlib import contextmanager
from datetime import datetime, timezone
import json
import os
import sqlite3
import uuid

from ..core.artifacts import canonical_json, data_digest


def now():
    return datetime.now(timezone.utc).isoformat()


SCHEMA = [
    """CREATE TABLE IF NOT EXISTS cloud_cases (
      tenant TEXT NOT NULL, case_id TEXT NOT NULL, domain TEXT NOT NULL,
      title TEXT NOT NULL, author TEXT NOT NULL, created_at TEXT NOT NULL,
      revision INTEGER NOT NULL, head_job_id TEXT, PRIMARY KEY(tenant,case_id))""",
    """CREATE TABLE IF NOT EXISTS cloud_members (
      tenant TEXT NOT NULL, case_id TEXT NOT NULL, actor TEXT NOT NULL,
      role TEXT NOT NULL CHECK(role IN ('OWNER','REVIEWER','READER')),
      PRIMARY KEY(tenant,case_id,actor),
      FOREIGN KEY(tenant,case_id) REFERENCES cloud_cases(tenant,case_id))""",
    """CREATE TABLE IF NOT EXISTS cloud_intakes (
      tenant TEXT NOT NULL, actor TEXT NOT NULL, operation TEXT NOT NULL,
      idempotency_key TEXT NOT NULL, request_hash TEXT NOT NULL,
      case_id TEXT NOT NULL, response_json TEXT, created_at TEXT NOT NULL,
      PRIMARY KEY(tenant,actor,operation,idempotency_key))""",
    """CREATE TABLE IF NOT EXISTS cloud_materials (
      tenant TEXT NOT NULL, case_id TEXT NOT NULL, material_id TEXT NOT NULL,
      name TEXT NOT NULL, kind TEXT NOT NULL, sha256 TEXT NOT NULL,
      object_key TEXT NOT NULL, version_id TEXT NOT NULL, size_bytes INTEGER NOT NULL,
      created_at TEXT NOT NULL, author TEXT NOT NULL,
      PRIMARY KEY(tenant,case_id,material_id),
      FOREIGN KEY(tenant,case_id) REFERENCES cloud_cases(tenant,case_id))""",
    """CREATE TABLE IF NOT EXISTS cloud_jobs (
      tenant TEXT NOT NULL, job_id TEXT NOT NULL, case_id TEXT NOT NULL,
      route TEXT NOT NULL CHECK(route IN ('G','C')), revision INTEGER NOT NULL,
      input_json TEXT NOT NULL, material_ids_json TEXT NOT NULL,
      request_hash TEXT NOT NULL, idempotency_key TEXT NOT NULL, author TEXT NOT NULL,
      status TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
      execution_name TEXT NOT NULL, execution_arn TEXT, request_json TEXT,
      result_sha256 TEXT, manifest_json TEXT, error_code TEXT,
      review_due TEXT, claim_id TEXT,
      PRIMARY KEY(tenant,job_id), UNIQUE(tenant,case_id,revision),
      UNIQUE(tenant,author,idempotency_key),
      FOREIGN KEY(tenant,case_id) REFERENCES cloud_cases(tenant,case_id))""",
    """CREATE TABLE IF NOT EXISTS cloud_approvals (
      tenant TEXT NOT NULL, approval_id TEXT NOT NULL, job_id TEXT NOT NULL,
      case_id TEXT NOT NULL, revision INTEGER NOT NULL, artifact_sha256 TEXT NOT NULL,
      decision TEXT NOT NULL CHECK(decision IN ('APPROVED','REJECTED')),
      actor TEXT NOT NULL, created_at TEXT NOT NULL,
      PRIMARY KEY(tenant,approval_id), UNIQUE(tenant,job_id),
      FOREIGN KEY(tenant,job_id) REFERENCES cloud_jobs(tenant,job_id))""",
    """CREATE TABLE IF NOT EXISTS cloud_events (
      tenant TEXT NOT NULL, event_id TEXT NOT NULL, case_id TEXT NOT NULL,
      job_id TEXT, event_type TEXT NOT NULL, actor TEXT NOT NULL,
      recorded_at TEXT NOT NULL, payload_json TEXT NOT NULL,
      PRIMARY KEY(tenant,event_id))""",
    """CREATE TABLE IF NOT EXISTS cloud_webhooks (
      tenant TEXT NOT NULL, provider TEXT NOT NULL, delivery_id TEXT NOT NULL,
      payload_sha256 TEXT NOT NULL, object_key TEXT NOT NULL, version_id TEXT NOT NULL,
      status TEXT NOT NULL, recorded_at TEXT NOT NULL,
      PRIMARY KEY(tenant,provider,delivery_id))""",
    """CREATE TABLE IF NOT EXISTS cloud_legacy_imports (
      tenant TEXT NOT NULL, import_id TEXT NOT NULL, case_id TEXT NOT NULL,
      manifest_json TEXT NOT NULL, created_at TEXT NOT NULL,
      PRIMARY KEY(tenant,import_id))""",
    """CREATE TABLE IF NOT EXISTS cloud_legacy_rows (
      tenant TEXT NOT NULL, import_id TEXT NOT NULL, database_name TEXT NOT NULL,
      table_name TEXT NOT NULL, row_index INTEGER NOT NULL,
      row_json TEXT NOT NULL, row_sha256 TEXT NOT NULL,
      PRIMARY KEY(tenant,import_id,database_name,table_name,row_index))""",
]


class Transaction:
    def __init__(self, connection, postgres):
        self.connection, self.postgres = connection, postgres

    def execute(self, sql, args=()):
        return self.connection.execute(sql.replace('?', '%s') if self.postgres else sql, args)

    def one(self, sql, args=(), *, lock=False):
        if lock and self.postgres:
            sql += ' FOR UPDATE'
        row = self.execute(sql, args).fetchone()
        return dict(row) if row is not None else None

    def all(self, sql, args=()):
        return [dict(row) for row in self.execute(sql, args).fetchall()]


class Store:
    def __init__(self, connection_factory, *, postgres=True):
        self.factory, self.postgres = connection_factory, postgres

    @classmethod
    def local(cls, path):
        """Explicit offline tests only; never selected from production environment."""
        def factory():
            con = sqlite3.connect(path, timeout=30)
            con.row_factory = sqlite3.Row
            con.execute('PRAGMA foreign_keys=ON')
            return con
        return cls(factory, postgres=False)

    @classmethod
    def from_env(cls):
        # No fallback to a local DB if cloud configuration is incomplete.
        import boto3
        import psycopg
        from psycopg.rows import dict_row
        from botocore.config import Config
        secret = boto3.client('secretsmanager', region_name='us-east-1', config=Config(
            retries={'total_max_attempts': 1})).get_secret_value(
                SecretId=os.environ['DB_SECRET_ARN'])
        credentials = json.loads(secret['SecretString'])
        def factory():
            return psycopg.connect(host=os.environ['DB_HOST'], dbname=os.environ['DB_NAME'],
                user=credentials['username'], password=credentials['password'],
                sslmode='verify-full', sslrootcert=os.environ['DB_SSL_ROOT_CERT'],
                connect_timeout=10, row_factory=dict_row)
        return cls(factory)

    @contextmanager
    def transaction(self):
        con = self.factory()
        try:
            if not self.postgres:
                con.execute('BEGIN IMMEDIATE')
            yield Transaction(con, self.postgres)
            con.commit()
        except BaseException:
            con.rollback()
            raise
        finally:
            con.close()

    def init(self):
        from .recovery import SCHEMA as recovery_schema
        with self.transaction() as tx:
            for sql in [*SCHEMA, *recovery_schema]:
                tx.execute(sql)

    @staticmethod
    def event(tx, tenant, case_id, job_id, event_type, actor, payload):
        tx.execute('INSERT INTO cloud_events VALUES(?,?,?,?,?,?,?,?)',
            (tenant, str(uuid.uuid4()), case_id, job_id, event_type, actor, now(), canonical_json(payload)))

    @staticmethod
    def case(tx, tenant, case_id, actor=None, roles=None, *, lock=False):
        row = tx.one('SELECT * FROM cloud_cases WHERE tenant=? AND case_id=?', (tenant, case_id), lock=lock)
        if row is None:
            raise PermissionError('CASE_NOT_ACCESSIBLE')
        if actor is not None:
            member = tx.one('SELECT role FROM cloud_members WHERE tenant=? AND case_id=? AND actor=?',
                            (tenant, case_id, actor))
            if member is None or (roles is not None and member['role'] not in roles):
                raise PermissionError('CASE_ROLE_REQUIRED')
        return row

    @staticmethod
    def job(tx, tenant, job_id, actor=None, roles=None, *, lock=False):
        row = tx.one('SELECT * FROM cloud_jobs WHERE tenant=? AND job_id=?', (tenant, job_id))
        if row is None:
            raise PermissionError('JOB_NOT_ACCESSIBLE')
        case = Store.case(tx, tenant, row['case_id'], actor, roles, lock=lock)
        if lock:
            row = tx.one('SELECT * FROM cloud_jobs WHERE tenant=? AND job_id=?', (tenant, job_id), lock=True)
        return row, case


def actor_id(principal):
    return principal.issuer + '#' + principal.subject
