"""AWS-only, pinned EKS proxy for the existing synthetic incident lab.

The Kubernetes IAM bearer is never reused as a product credential. GitLab uses
PRIVATE-TOKEN; AWX uses a dedicated non-admin user's session/CSRF cookies. The
legacy local product adapter and its URL restrictions remain unchanged.
"""
from __future__ import annotations

import base64
import copy
from datetime import datetime, timezone
from hashlib import sha1, sha256
from http.client import HTTPSConnection
from http.cookies import SimpleCookie
import ipaddress
import json
import math
import re
import socket
import ssl
import time
from urllib.error import HTTPError
from urllib.parse import parse_qsl, quote, unquote, urlencode, urlsplit
from urllib.request import Request, build_opener, ProxyHandler, HTTPSHandler, HTTPRedirectHandler

SCHEMA = 'ila.eca.eks-proxy.v1'
MAX_BODY = 1024 * 1024
SERVICES = {'awx': ('ila-awx', 'awx-service', 80),
            'gitlab': ('ila-gitlab', 'gitlab-webservice-default', 8181),
            'prometheus': ('ila-monitoring', 'prometheus', 9090)}
PROBE = 'probe_success{job="ila-demo",instance="http://web.ila-demo.svc.cluster.local/"}'
PROM_QUERIES = {PROBE, PROBE + '[60s]', 'timestamp(' + PROBE + ')',
                'ALERTS{job="ila-demo",instance="http://web.ila-demo.svc.cluster.local/"}'}
SECRET_ARN = re.compile(r'arn:aws:secretsmanager:us-east-1:[0-9]{12}:secret:[A-Za-z0-9/_+=.@-]+')
SHA = re.compile(r'[a-f0-9]{40}')
REVIEW_BRANCH = re.compile(r'ila-recovery/[A-Za-z0-9_-]{1,80}')
REVIEW_FILE = re.compile(r'reviews/[A-Za-z0-9_-]{1,80}/manifest\.json')


class ResultUnknown(RuntimeError):
    """A POST may have run. Reconcile the caller's durable reservation."""


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def iam_token(cluster, region='us-east-1'):
    import boto3
    from botocore.config import Config
    from botocore.signers import RequestSigner
    session = boto3.Session(region_name=region)
    sts = session.client('sts', config=Config(retries={'total_max_attempts': 1}))
    credentials = session.get_credentials()
    if credentials is None:
        raise PermissionError('EKS_RUNTIME_ROLE_CREDENTIALS_REQUIRED')
    signer = RequestSigner(sts.meta.service_model.service_id, region, 'sts', 'v4', credentials, session.events)
    request = {'method': 'GET', 'url': f'https://sts.{region}.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15',
               'body': {}, 'headers': {'x-k8s-aws-id': cluster}, 'context': {}}
    value = signer.generate_presigned_url(request, region_name=region, expires_in=60, operation_name='')
    return 'k8s-aws-v1.' + base64.urlsafe_b64encode(value.encode()).decode().rstrip('=')


def _secret_from_aws(arn):
    import boto3
    from botocore.config import Config
    result = boto3.client('secretsmanager', region_name='us-east-1',
        config=Config(retries={'total_max_attempts': 1}, connect_timeout=5, read_timeout=10)).get_secret_value(SecretId=arn)
    raw = result.get('SecretString', '')
    if not isinstance(raw, str) or len(raw) > 16384:
        raise PermissionError('EKS_PRODUCT_SECRET_INVALID')
    return _json(raw)


def _json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError('EKS_JSON_DUPLICATE_KEY')
            result[key] = value
        return result
    def nonfinite(_):
        raise ValueError('EKS_JSON_NONFINITE')
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=nonfinite)


def _live_request(request, *, context, addresses, timeout, max_body):
    # Connect to the already validated private IP, retaining the original host
    # for TLS/SNI. A second DNS lookup cannot redirect a credential-bearing call.
    class PinnedConnection(HTTPSConnection):
        def connect(self):
            self.sock = socket.create_connection((addresses[0], 443), self.timeout)
            self.sock = context.wrap_socket(self.sock, server_hostname=self.host)
    class Handler(HTTPSHandler):
        def https_open(self, req):
            return self.do_open(PinnedConnection, req, context=context)
    opener = build_opener(ProxyHandler({}), Handler(context=context), NoRedirect())
    try:
        response = opener.open(request, timeout=timeout)
    except HTTPError as error:
        response = error
    with response:
        raw = response.read(max_body + 1)
        return {'status': response.code, 'raw': raw, 'headers': list(response.headers.raw_items())}


class EKSProxy:
    """Trusted operator binding, not URLs/targets obtained from model output.

    A test requester accepts (urllib Request, context=..., addresses=...,
    timeout=..., max_body=...) and returns status/raw/headers. Its provenance
    is always MOCK. Secret provider receives an exact Secrets Manager ARN and
    returns AWX {username,password} or GitLab {token}; values are not logged.
    """
    def __init__(self, binding, *, secret_provider=None, requester=None,
                 token_provider=None, resolver=None, clock=None, timeout=15, max_body=MAX_BODY):
        if type(binding) is not dict or binding.get('schema') != SCHEMA:
            raise PermissionError('EKS_TRUSTED_BINDING_REQUIRED')
        self.binding = copy.deepcopy(binding)
        self.endpoint = binding.get('endpoint', '')
        parsed = urlsplit(self.endpoint)
        if (parsed.scheme != 'https' or not parsed.hostname or parsed.username is not None
                or parsed.password is not None or parsed.port is not None or parsed.path not in ('', '/')
                or parsed.query or parsed.fragment or '\\' in self.endpoint
                or not re.fullmatch(r'[a-z0-9.-]+\.us-east-1\.eks\.amazonaws\.com', parsed.hostname)):
            raise PermissionError('EXACT_EKS_HTTPS_ENDPOINT_REQUIRED')
        self.endpoint = self.endpoint.rstrip('/')
        self.host = parsed.hostname
        cluster = binding.get('cluster')
        if not isinstance(cluster, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,99}', cluster):
            raise PermissionError('EKS_CLUSTER_BINDING_INVALID')
        self.network = ipaddress.ip_network(binding.get('vpc_cidr', '10.86.0.0/16'), strict=True)
        private = [ipaddress.ip_network(n) for n in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')]
        if self.network.version != 4 or not any(self.network.subnet_of(n) for n in private):
            raise PermissionError('EKS_PRIVATE_VPC_CIDR_REQUIRED')
        if not .2 <= timeout <= 30 or type(max_body) is not int or not 1024 <= max_body <= MAX_BODY:
            raise ValueError('EKS_TRANSPORT_LIMIT_INVALID')
        try:
            ca = base64.b64decode(binding.get('ca_data', ''), validate=True)
            if not 100 <= len(ca) <= 32768:
                raise ValueError()
            self.context = ssl.create_default_context(cadata=ca.decode('ascii'))
        except Exception:
            raise PermissionError('EKS_PINNED_CA_INVALID') from None
        self.ca_sha256 = sha256(ca).hexdigest()
        self.services = binding.get('services', {})
        for provider, (namespace, service, port) in SERVICES.items():
            pin = self.services.get(namespace + '/' + service)
            if type(pin) is not dict or pin.get('port') != port or not self._uid(pin.get('uid')):
                raise PermissionError('EKS_PRODUCT_SERVICE_PIN_REQUIRED')
        self.demo_uid = binding.get('demo_service_uid', self.services.get('ila-demo/web', {}).get('uid'))
        if not self._uid(self.demo_uid):
            raise PermissionError('EKS_DEMO_SERVICE_PIN_REQUIRED')
        self.requester = requester or _live_request
        self.execution_kind = 'MOCK' if requester is not None else 'LIVE'
        self.secret_provider = secret_provider or _secret_from_aws
        self.token_provider = token_provider or (lambda: iam_token(cluster))
        self.resolver = resolver or (lambda host: [r[4][0] for r in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)])
        self.clock, self.timeout, self.max_body = clock or time.time, timeout, max_body
        self._pin_until = {}
        self._sensitive = set()
        self._awx_state, self._awx_cookie, self._awx_csrf, self._awx_until = 'NEW', '', '', 0
        self._gitlab_token, self._gitlab_until = None, 0
        self._uncertain_posts = set()

    @staticmethod
    def _uid(value):
        return isinstance(value, str) and bool(re.fullmatch(r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}', value))

    def _send(self, method, path, *, body=None, headers=None, login=False, form=False):
        if method not in {'GET', 'POST'} or not path.startswith('/') or path.startswith('//') or '\\' in path:
            raise PermissionError('EKS_REQUEST_DENIED')
        addresses = sorted(set(self.resolver(self.host)))
        if not addresses or any(ipaddress.ip_address(a).version != 4 or ipaddress.ip_address(a) not in self.network for a in addresses):
            raise PermissionError('EKS_DNS_OUTSIDE_PINNED_PRIVATE_VPC')
        bearer = self.token_provider()
        if (not isinstance(bearer, str) or not bearer.startswith('k8s-aws-v1.')
                or len(bearer) > 16384 or any(c.isspace() for c in bearer)):
            raise PermissionError('EKS_IAM_BEARER_INVALID')
        self._sensitive.add(bearer)
        encoded = (urlencode(body).encode() if form else json.dumps(body, allow_nan=False, separators=(',', ':')).encode()) if body is not None else None
        if encoded is not None and len(encoded) > self.max_body:
            raise ValueError('EKS_REQUEST_OVER_LIMIT')
        post_key = sha256(path.encode() + b'\x00' + (encoded or b'')).hexdigest() if method == 'POST' else None
        if post_key in self._uncertain_posts:
            raise ResultUnknown('EKS_POST_RESULT_UNKNOWN_NO_RESEND')
        request_headers = {'Accept': 'application/json', 'Authorization': 'Bearer ' + bearer}
        if encoded is not None:
            request_headers['Content-Type'] = 'application/x-www-form-urlencoded' if form else 'application/json'
        if headers:
            if any(k.lower() == 'authorization' or '\r' in v or '\n' in v for k, v in headers.items()):
                raise PermissionError('EKS_PRODUCT_AUTH_HEADER_INVALID')
            request_headers.update(headers)
        request = Request(self.endpoint + path, data=encoded, method=method, headers=request_headers)
        try:
            reply = self.requester(request, context=self.context, addresses=addresses,
                                   timeout=self.timeout, max_body=self.max_body)
        except Exception:
            if method == 'POST':
                self._uncertain_posts.add(post_key)
                raise ResultUnknown('EKS_POST_RESULT_UNKNOWN_NO_RESEND') from None
            raise RuntimeError('EKS_READ_FAILED') from None
        if (type(reply) is not dict or type(reply.get('status')) is not int
                or not 100 <= reply['status'] <= 599 or type(reply.get('raw')) is not bytes):
            if post_key:self._uncertain_posts.add(post_key)
            raise ResultUnknown('EKS_POST_RESULT_UNKNOWN_NO_RESEND') if method == 'POST' else ValueError('EKS_RESPONSE_INVALID')
        if len(reply['raw']) > self.max_body:
            if post_key:self._uncertain_posts.add(post_key)
            raise ResultUnknown('EKS_POST_RESULT_UNKNOWN_NO_RESEND') if method == 'POST' else ValueError('EKS_RESPONSE_OVER_LIMIT')
        values = reply.get('headers', [])
        reply = dict(reply, headers=list(values.items()) if isinstance(values, dict) else list(values), _post_key=post_key)
        if (len(reply['headers']) > 128 or any(not isinstance(row, (tuple, list)) or len(row) != 2
                or any(not isinstance(v, str) or '\r' in v or '\n' in v for v in row) for row in reply['headers'])):
            if post_key:self._uncertain_posts.add(post_key)
            raise ResultUnknown('EKS_POST_RESULT_UNKNOWN_NO_RESEND') if post_key else ValueError('EKS_RESPONSE_HEADERS_INVALID')
        if any(secret.encode() in reply['raw'] for secret in self._sensitive if len(secret) >= 8):
            if post_key:
                self._uncertain_posts.add(post_key)
                raise ResultUnknown('EKS_POST_RESULT_UNKNOWN_NO_RESEND')
            raise PermissionError('EKS_PRODUCT_CREDENTIAL_ECHO_DENIED')
        if 300 <= reply['status'] < 400:
            locations = [v for k, v in reply['headers'] if k.lower() == 'location']
            if not login or reply['status'] not in {302, 303} or any(not v.startswith('/') or v.startswith('//') for v in locations):
                if post_key:
                    self._uncertain_posts.add(post_key)
                    raise ResultUnknown('EKS_POST_RESULT_UNKNOWN_NO_RESEND')
                raise PermissionError('EKS_PROXY_REDIRECT_DENIED')
        if method == 'POST' and reply['status'] >= 500:
            self._uncertain_posts.add(post_key)
            raise ResultUnknown('EKS_POST_RESULT_UNKNOWN_NO_RESEND')
        return reply

    def _public(self, reply, *, raw_allowed=False):
        content_types = [v.split(';', 1)[0].strip().lower() for k, v in reply['headers'] if k.lower() == 'content-type']
        if (200 <= reply['status'] < 300 and reply['raw'] and not raw_allowed
                and (len(content_types) != 1 or not (content_types[0] == 'application/json' or content_types[0].endswith('+json')))):
            raise ValueError('EKS_JSON_RESPONSE_REQUIRED')
        try:
            body = _json(reply['raw'].decode('utf-8')) if reply['raw'] else {}
        except (ValueError, UnicodeError):
            if 200 <= reply['status'] < 300 and not raw_allowed:
                raise ValueError('EKS_JSON_RESPONSE_REQUIRED') from None
            body = None
        safe_headers = {k.lower(): v[:512] for k, v in reply['headers'] if k.lower() in {
            'content-type', 'date', 'etag', 'x-next-page', 'x-page', 'x-per-page', 'x-total', 'x-total-pages'}}
        return {'status': reply['status'], 'body': body, 'raw': reply['raw'], 'headers': safe_headers,
                'response_sha256': sha256(reply['raw']).hexdigest(),
                'observed_at': datetime.fromtimestamp(self.clock(), timezone.utc).isoformat(),
                'execution_kind': self.execution_kind, 'transport': 'EKS_PRIVATE_API_TLS_CA_PINNED'}

    def _verify_service(self, provider, *, fresh=False):
        if not fresh and self._pin_until.get(provider, 0) > self.clock():
            return
        ns, name, port = SERVICES[provider]
        result = self._public(self._send('GET', f'/api/v1/namespaces/{ns}/services/{name}'))
        value = result['body']
        pin = self.services[ns + '/' + name]
        if (result['status'] != 200 or type(value) is not dict
                or value.get('metadata', {}).get('uid') != pin['uid']
                or value.get('metadata', {}).get('name') != name or value.get('metadata', {}).get('namespace') != ns
                or value.get('spec', {}).get('type', 'ClusterIP') != 'ClusterIP'
                or port not in [row.get('port') for row in value.get('spec', {}).get('ports', [])]):
            raise PermissionError('EKS_PRODUCT_SERVICE_IDENTITY_CHANGED')
        self._pin_until[provider] = self.clock() + 30

    def read_kube(self, kind, name=None):
        aliases = {'services': 'service', 'deployments': 'deployment', 'pod': 'pods', 'endpointslice': 'endpointslices'}
        kind = aliases.get(kind, kind)
        if kind in {'service', 'deployment'} and name == 'web':
            path = '/api/v1/namespaces/ila-demo/services/web' if kind == 'service' else '/apis/apps/v1/namespaces/ila-demo/deployments/web'
        elif kind == 'pods' and name is None:
            path = '/api/v1/namespaces/ila-demo/pods?limit=50'
        elif kind == 'endpointslices' and name is None:
            path = '/apis/discovery.k8s.io/v1/namespaces/ila-demo/endpointslices?labelSelector=kubernetes.io%2Fservice-name%3Dweb&limit=50'
        else:
            raise PermissionError('EKS_DEMO_READ_SCOPE_DENIED')
        result = self._public(self._send('GET', path))
        if kind == 'service' and result['status'] == 200:
            if type(result['body']) is not dict or result['body'].get('metadata', {}).get('uid') != self.demo_uid:
                raise PermissionError('EKS_DEMO_SERVICE_IDENTITY_CHANGED')
        return result

    def _secret(self, provider):
        arn = self.binding.get(provider + '_secret_arn')
        if not isinstance(arn, str) or not SECRET_ARN.fullmatch(arn):
            raise PermissionError('EKS_EXACT_PRODUCT_SECRET_ARN_REQUIRED')
        try:
            secret = self.secret_provider(arn)
        except Exception:
            raise PermissionError('EKS_PRODUCT_SECRET_UNAVAILABLE') from None
        if type(secret) is not dict:
            raise PermissionError('EKS_PRODUCT_SECRET_INVALID')
        if secret.get('expires_at'):
            try:
                expiry = datetime.fromisoformat(secret['expires_at'].replace('Z', '+00:00'))
                if expiry.tzinfo is None or expiry.timestamp() <= self.clock() + 60:
                    raise ValueError()
            except (ValueError, TypeError, AttributeError):
                raise PermissionError('EKS_PRODUCT_CREDENTIAL_EXPIRED') from None
        return secret

    @staticmethod
    def _cookies(headers):
        result = {}
        for name, value in headers:
            if name.lower() != 'set-cookie':
                continue
            parsed = SimpleCookie(); parsed.load(value)
            for key in ('csrftoken', 'awx_sessionid', 'sessionid'):
                if key in parsed:
                    v = parsed[key].value
                    if not re.fullmatch(r'[A-Za-z0-9._~+/=-]{1,4096}', v):
                        raise PermissionError('AWX_COOKIE_INVALID')
                    result[key] = v
        return result

    def _proxy_path(self, provider, path):
        namespace, service, port = SERVICES[provider]
        return f'/api/v1/namespaces/{namespace}/services/{service}:{port}/proxy' + path

    def _gitlab_file_read(self, path, headers):
        """Resolve one already-allowlisted file through query path + blob ID.

        The Kubernetes service proxy reconstructs its upstream URL.Path from
        decoded request path parts. Encoded slash selectors therefore do not
        retain the GitLab route semantics; extra percent encoding is not a fix.
        Only this logical file operation is adapted. No general tree/blob API
        authority is granted to callers, and no read is silently replayed.
        https://github.com/kubernetes/apiserver/blob/v0.35.0/pkg/endpoints/handlers/get.go#L128-L155
        """
        parsed = urlsplit(path)
        pid = self.binding['gitlab_project_id']
        prefix = f'/api/v4/projects/{pid}/repository/'
        relative = unquote(unquote(parsed.path.removeprefix(prefix + 'files/')))
        raw = relative.endswith('/raw')
        relative = relative.removesuffix('/raw') if raw else relative
        ref = dict(parse_qsl(parsed.query, keep_blank_values=True)).get('ref', '')
        if relative in {'read.yml', 'repair.yml'}:
            directory = ''
        elif relative == 'library/ila_demo_service.py':
            directory = 'library'
        elif re.fullmatch(r'reviews/[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}/manifest\.json', relative):
            directory = relative.rsplit('/', 1)[0]
        else:
            raise PermissionError('GITLAB_EXACT_FILE_RESOLUTION_SCOPE_REQUIRED')
        if not parsed.path.startswith(prefix + 'files/') or not SHA.fullmatch(ref):
            raise PermissionError('GITLAB_FIXED_FILE_REF_REQUIRED')
        logical = {'provider': 'gitlab', 'method': 'GET', 'path': path, 'file_path': relative, 'ref': ref}
        receipts = []

        def get(request_path, source, *, raw_allowed=False):
            response = self._public(self._send('GET', self._proxy_path('gitlab', request_path), headers=headers),
                raw_allowed=raw_allowed)
            receipts.append({'source': source, 'request_path': request_path, 'http_status': response['status'],
                'observed_at': response['observed_at'], 'response_sha256': response['response_sha256'],
                'raw_base64': base64.b64encode(response['raw']).decode('ascii'),
                'execution_kind': response['execution_kind']})
            return response

        def wrapped(response):
            return {**response, 'transport_operation': 'GITLAB_TREE_BLOB_FILE_READ',
                'logical_request': logical, 'transport_receipts': receipts}

        tree_path = prefix + 'tree?' + urlencode({'ref': ref, 'path': directory, 'per_page': 100, 'recursive': 'false'})
        tree = get(tree_path, 'gitlab_repository_tree')
        if tree['status'] != 200:
            return wrapped(tree)
        entries = tree['body']
        next_page = tree['headers'].get('x-next-page', '')
        if (type(entries) is not list or len(entries) >= 100 or next_page not in {'', '0'}
                or any(type(entry) is not dict for entry in entries)):
            raise PermissionError('GITLAB_FILE_TREE_INCOMPLETE_OR_INVALID')
        matches = [entry for entry in entries if entry.get('path') == relative]
        if (len(matches) != 1 or matches[0].get('type') != 'blob'
                or matches[0].get('name') != relative.rsplit('/', 1)[-1]
                or not isinstance(matches[0].get('id'), str) or not SHA.fullmatch(matches[0]['id'])):
            raise PermissionError('GITLAB_FILE_TREE_BINDING_MISMATCH')
        blob_id = matches[0]['id']
        blob = get(prefix + 'blobs/' + blob_id + ('/raw' if raw else ''),
            'gitlab_repository_blob', raw_allowed=raw)
        if blob['status'] != 200:
            return wrapped(blob)
        if raw:
            content = blob['raw']
        else:
            value = blob['body']
            if (type(value) is not dict or value.get('sha') != blob_id or value.get('encoding') != 'base64'
                    or type(value.get('size')) is not int or not 0 <= value['size'] <= self.max_body
                    or not isinstance(value.get('content'), str)):
                raise PermissionError('GITLAB_FILE_BLOB_BINDING_MISMATCH')
            try:
                content = base64.b64decode(value['content'], validate=True)
            except (ValueError, TypeError):
                raise PermissionError('GITLAB_FILE_BLOB_BASE64_INVALID') from None
            if len(content) != value['size']:
                raise PermissionError('GITLAB_FILE_BLOB_SIZE_MISMATCH')
        # This is the repository's Git object identifier, not a fabricated file
        # response. Keep the actual Blob API body/raw bytes unmodified.
        object_header = b'blob ' + str(len(content)).encode('ascii') + b'\x00'
        if sha1(object_header + content, usedforsecurity=False).hexdigest() != blob_id:
            raise PermissionError('GITLAB_FILE_BLOB_OBJECT_HASH_MISMATCH')
        return wrapped(blob)

    def _awx_auth(self):
        if self._awx_state in {'STARTING', 'UNKNOWN', 'REJECTED'}:
            raise PermissionError('AWX_AUTHENTICATION_REQUIRES_OPERATOR_RECONCILIATION')
        if self._awx_state == 'READY' and self._awx_until > self.clock():
            return
        self._awx_state = 'STARTING'
        try:
            secret = self._secret('awx')
            username, password = secret.get('username'), secret.get('password')
            if (not isinstance(username, str) or not re.fullmatch(r'[A-Za-z0-9_.@+-]{1,150}', username)
                    or username.lower() == 'admin' or not isinstance(password, str) or not 8 <= len(password) <= 4096):
                raise PermissionError('AWX_DEDICATED_RUNTIME_CREDENTIAL_REQUIRED')
            self._sensitive.add(password)
            # AWX 24.6.1 LoggedLoginView negotiates an HTML login form and
            # returns 406 for application/json. Product API reads stay JSON.
            # https://github.com/ansible/awx/blob/24.6.1/awx/api/generics.py#L73-L87
            initial = self._send('GET', self._proxy_path('awx', '/api/login/'),
                headers={'Accept': 'text/html'}, login=True)
            if initial['status'] != 200:
                raise PermissionError('AWX_LOGIN_GET_HTTP_' + str(initial['status']))
            cookies = self._cookies(initial['headers'])
            if not cookies.get('csrftoken'):
                raise PermissionError('AWX_CSRF_COOKIE_REQUIRED')
            csrf = cookies['csrftoken']
            headers = {'Accept': 'text/html', 'Cookie': 'csrftoken=' + csrf, 'X-CSRFToken': csrf}
            self._verify_service('awx', fresh=True)
            reply = self._send('POST', self._proxy_path('awx', '/api/login/'),
                body={'username': username, 'password': password, 'csrfmiddlewaretoken': csrf}, headers=headers, login=True, form=True)
            cookies.update(self._cookies(reply['headers']))
            if reply['status'] not in {200, 204, 302, 303} or not any(cookies.get(k) for k in ('awx_sessionid', 'sessionid')):
                raise PermissionError('AWX_SESSION_AUTHENTICATION_FAILED')
            self._awx_csrf = cookies['csrftoken']
            self._awx_cookie = '; '.join(k + '=' + v for k, v in cookies.items())
            self._sensitive.update(cookies.values())
            identity = self._public(self._send('GET', self._proxy_path('awx', '/api/v2/me/'),
                headers={'Cookie': self._awx_cookie, 'X-CSRFToken': self._awx_csrf}))
            body = identity['body']; rows = body.get('results', []) if type(body) is dict else []
            if (identity['status'] != 200 or len(rows) != 1 or rows[0].get('username') != username
                    or rows[0].get('is_superuser') is not False or rows[0].get('is_system_auditor') is True
                    or (secret.get('user_id') is not None and rows[0].get('id') != secret['user_id'])):
                raise PermissionError('AWX_RUNTIME_IDENTITY_OR_PRIVILEGE_MISMATCH')
            self._awx_state, self._awx_until = 'READY', self.clock() + 300
        except Exception as error:
            self._awx_state = 'UNKNOWN' if isinstance(error, ResultUnknown) else 'REJECTED'
            self._awx_cookie, self._awx_csrf = '', ''
            raise

    def _gitlab_auth(self):
        if self._gitlab_token and self._gitlab_until > self.clock():
            return
        secret = self._secret('gitlab'); token = secret.get('token')
        if not isinstance(token, str) or not 16 <= len(token) <= 4096 or any(c.isspace() for c in token):
            raise PermissionError('GITLAB_DEDICATED_RUNTIME_TOKEN_REQUIRED')
        self._sensitive.add(token)
        identity = self._public(self._send('GET', self._proxy_path('gitlab', '/api/v4/user'), headers={'PRIVATE-TOKEN': token}))
        user = identity['body']
        if (identity['status'] != 200 or type(user) is not dict or user.get('username') == 'root'
                or user.get('is_admin') is True
                or (secret.get('user_id') is not None and user.get('id') != secret['user_id'])):
            raise PermissionError('GITLAB_RUNTIME_IDENTITY_OR_PRIVILEGE_MISMATCH')
        self._gitlab_token, self._gitlab_until = token, self.clock() + 60

    def _allow(self, provider, method, path):
        if provider not in SERVICES or method not in {'GET', 'POST'} or not isinstance(path, str) or len(path) > 4096:
            raise PermissionError('EKS_PRODUCT_OPERATION_DENIED')
        parsed = urlsplit(path)
        decoded = unquote(unquote(parsed.path))
        if (parsed.scheme or parsed.netloc or parsed.fragment or '\\' in path or '\\' in decoded or '%' in decoded or not parsed.path.startswith('/')
                or '//' in decoded or any(s in {'.', '..'} for s in decoded.split('/'))):
            raise PermissionError('EKS_PRODUCT_PATH_DENIED')
        items = parse_qsl(parsed.query, keep_blank_values=True)
        if len(dict(items)) != len(items):
            raise PermissionError('EKS_PRODUCT_QUERY_DUPLICATE')
        query = dict(items); base = parsed.path
        if provider == 'prometheus':
            allowed = method == 'GET' and ((base == '/api/v1/alerts' and not query)
                or (base == '/api/v1/query' and set(query) <= {'query', 'time'} and query.get('query') in PROM_QUERIES))
            if 'time' in query:
                try:
                    if not math.isfinite(float(query['time'])) or float(query['time']) <= 0:raise ValueError()
                except ValueError:allowed = False
        elif provider == 'gitlab':
            pid = self.binding.get('gitlab_project_id')
            if type(pid) is not int or pid <= 0:raise PermissionError('GITLAB_PROJECT_PIN_REQUIRED')
            prefix = f'/api/v4/projects/{pid}'
            get = (base in {prefix, '/api/v4/user', prefix + '/merge_requests'} or bool(re.fullmatch(re.escape(prefix) + r'/(?:merge_requests/[0-9]+(?:/notes)?|repository/commits/[a-f0-9]{40}|repository/tree)', base)))
            # Standard GitLab approvals are observed, never submitted by this
            # executor. This single-object read accepts no extra selectors.
            approval_get = bool(re.fullmatch(re.escape(prefix) + r'/merge_requests/[1-9][0-9]*/approvals', base))
            branch = decoded.removeprefix(prefix + '/repository/branches/')
            if decoded.startswith(prefix + '/repository/branches/'):
                get = branch == 'main' or bool(REVIEW_BRANCH.fullmatch(branch))
            member = re.fullmatch(re.escape(prefix) + r'/members/(?:all/)?([0-9]+)', base)
            if member:
                reviewers = self.binding.get('gitlab_reviewer_ids', self.binding.get('reviewer_ids', []))
                get = type(reviewers) is list and int(member[1]) in reviewers
            file = re.fullmatch(re.escape(prefix) + r'/repository/files/[^?]+', base)
            if file:
                relative = decoded.removeprefix(prefix + '/repository/files/').removesuffix('/raw')
                get = bool(SHA.fullmatch(query.get('ref', ''))) and (relative in {'read.yml', 'repair.yml', 'library/ila_demo_service.py'} or bool(REVIEW_FILE.fullmatch(relative)))
            allowed = (method == 'GET' and ((approval_get and not query) or
                (get and set(query) <= {'page', 'per_page', 'ref', 'recursive', 'state', 'source_branch', 'target_branch', 'order_by', 'sort'})))
            allowed = allowed or (method == 'POST' and not query and base in {prefix + '/repository/commits', prefix + '/merge_requests'})
        else:
            templates = self.binding.get('awx_template_ids', [])
            templates = templates if type(templates) is list and all(type(i) is int and i > 0 for i in templates) else []
            known = {'/api/v2/me/'}
            for collection, key in [('projects', 'awx_project_id'), ('inventories', 'awx_inventory_id'),
                                    ('credentials', 'awx_credential_id'), ('execution_environments', 'awx_execution_environment_id')]:
                value = self.binding.get(key)
                if type(value) is int and value > 0:
                    known.add(f'/api/v2/{collection}/{value}/')
                    if collection == 'inventories':known.add(f'/api/v2/inventories/{value}/hosts/')
            for tid in templates:
                known.update({f'/api/v2/job_templates/{tid}/', f'/api/v2/job_templates/{tid}/credentials/'})
            get = base in known or bool(re.fullmatch(r'/api/v2/jobs/[0-9]+/(?:stdout/|job_events/)?', base))
            if base == '/api/v2/jobs/':
                get = query.get('job_template') in {str(i) for i in templates}
            allowed = method == 'GET' and get and set(query) <= {'page', 'page_size', 'job_template', 'order_by', 'format'}
            allowed = allowed or (method == 'POST' and not query and base in {f'/api/v2/job_templates/{i}/launch/' for i in templates})
        for key in ('page', 'page_size', 'per_page'):
            if key in query and (not query[key].isdigit() or not 1 <= int(query[key]) <= (20 if key == 'page' else 100)):
                allowed = False
        if not allowed:
            raise PermissionError('EKS_PRODUCT_OPERATION_DENIED')

    def _gitlab_write(self, path, body):
        if type(body) is not dict:
            raise PermissionError('GITLAB_REVIEW_WRITE_CONTRACT_REQUIRED')
        if path.endswith('/repository/commits'):
            if (set(body) - {'branch', 'start_sha', 'commit_message', 'actions'}
                    or not REVIEW_BRANCH.fullmatch(str(body.get('branch', '')))
                    or not SHA.fullmatch(str(body.get('start_sha', '')))
                    or (self.binding.get('scm_commit') and body.get('start_sha') != self.binding['scm_commit'])
                    or type(body.get('commit_message')) is not str or not 1 <= len(body['commit_message']) <= 500
                    or type(body.get('actions')) is not list or len(body['actions']) != 1):
                raise PermissionError('GITLAB_REVIEW_COMMIT_ONLY')
            action = body['actions'][0]
            if (type(action) is not dict or set(action) - {'action', 'file_path', 'content', 'encoding'}
                    or not {'action', 'file_path', 'content'} <= set(action)
                    or action.get('encoding', 'text') != 'text'
                    or action.get('action') != 'create' or not REVIEW_FILE.fullmatch(str(action.get('file_path', '')))
                    or body['branch'].split('/', 1)[1] != action['file_path'].split('/')[1]
                    or type(action.get('content')) is not str or not 1 <= len(action['content'].encode()) <= 128000):
                raise PermissionError('GITLAB_REVIEW_MANIFEST_CREATE_ONLY')
        else:
            reviewers = self.binding.get('gitlab_reviewer_ids', self.binding.get('reviewer_ids', []))
            if (set(body) - {'source_branch', 'target_branch', 'title', 'description', 'reviewer_ids', 'remove_source_branch', 'squash'}
                    or not REVIEW_BRANCH.fullmatch(str(body.get('source_branch', ''))) or body.get('target_branch') != 'main'
                    or type(body.get('title')) is not str or not 1 <= len(body['title']) <= 200
                    or type(body.get('description', '')) is not str or len(body.get('description', '')) > 16000
                    or type(body.get('reviewer_ids', [])) is not list
                    or any(type(i) is not int or i not in reviewers for i in body.get('reviewer_ids', []))
                    or body.get('remove_source_branch', False) is not False or body.get('squash', False) is not False):
                raise PermissionError('GITLAB_REVIEW_MR_CREATE_ONLY')

    def product(self, provider, method, path, body=None):
        provider = provider.lower() if isinstance(provider, str) else provider
        self._allow(provider, method, path)
        if provider == 'gitlab' and method == 'POST':
            self._gitlab_write(path, body)
        if method == 'GET' and body is not None:
            raise PermissionError('EKS_GET_BODY_DENIED')
        self._verify_service(provider, fresh=method == 'POST')
        headers = {}
        if provider == 'awx':
            self._awx_auth()
            headers = {'Cookie': self._awx_cookie, 'X-CSRFToken': self._awx_csrf}
        elif provider == 'gitlab':
            self._gitlab_auth(); headers = {'PRIVATE-TOKEN': self._gitlab_token}
            if method == 'GET' and '/repository/files/' in urlsplit(path).path:
                return self._gitlab_file_read(path, headers)
        if method == 'POST':
            self._verify_service(provider, fresh=True)
        reply = self._send(method, self._proxy_path(provider, path), body=body, headers=headers)
        try:
            result = self._public(reply,
                raw_allowed=provider == 'gitlab' and '/repository/files/' in path and path.split('?')[0].endswith('/raw'))
        except (ValueError, UnicodeError):
            if method == 'POST':
                self._uncertain_posts.add(reply['_post_key'])
                raise ResultUnknown('EKS_POST_RESULT_UNKNOWN_NO_RESEND') from None
            raise
        # Never reauthenticate then silently replay an already-sent POST.
        if provider == 'awx' and result['status'] in {401, 403}:
            self._awx_state, self._awx_cookie, self._awx_csrf = 'REJECTED', '', ''
        return result
