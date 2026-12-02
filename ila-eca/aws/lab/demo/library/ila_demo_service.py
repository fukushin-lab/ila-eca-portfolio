#!/usr/bin/python
"""Fixed LAB Service read/selector patch. Never asserts application recovery."""
import json
import os
import re
import ssl
from urllib.error import HTTPError
from urllib.request import Request, build_opener, ProxyHandler, HTTPSHandler, HTTPRedirectHandler

URL = 'https://kubernetes.default.svc/api/v1/namespaces/ila-demo/services/web'
FIELDS = {'schema', 'namespace', 'service', 'uid', 'resource_version', 'before_selector',
          'after_selector', 'review_manifest_sha256'}


def patch_for(change, current, expected_uid):
    if (type(change) is not dict or set(change) != FIELDS
            or change['schema'] != 'ila.eca.eks-service-change.v1'
            or change['namespace'] != 'ila-demo' or change['service'] != 'web'
            or change['uid'] != expected_uid
            or not re.fullmatch('[a-f0-9]{64}', str(change['review_manifest_sha256']))):
        raise PermissionError('EXACT_REVIEWED_LAB_SERVICE_CHANGE_REQUIRED')
    meta = current['metadata']
    if (meta['uid'] != expected_uid or meta['namespace'] != 'ila-demo' or meta['name'] != 'web'
            or meta['resourceVersion'] != change['resource_version']
            or current['spec']['selector'] != change['before_selector']):
        raise PermissionError('SERVICE_IDENTITY_VERSION_OR_SELECTOR_CHANGED')
    for key in ('before_selector', 'after_selector'):
        labels = change[key]
        if (type(labels) is not dict or not labels or len(labels) > 16
                or any(type(k) is not str or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9./_-]{0,252}', k)
                       or type(v) is not str or not re.fullmatch(r'[A-Za-z0-9_.-]{0,63}', v)
                       for k, v in labels.items())):
            raise ValueError('SELECTOR_INVALID')
    if change['before_selector'] == change['after_selector']:
        raise ValueError('SELECTOR_CHANGE_REQUIRED')
    return [{'op': 'test', 'path': '/metadata/uid', 'value': expected_uid},
            {'op': 'test', 'path': '/metadata/resourceVersion', 'value': change['resource_version']},
            {'op': 'test', 'path': '/spec/selector', 'value': change['before_selector']},
            {'op': 'replace', 'path': '/spec/selector', 'value': change['after_selector']}]


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise PermissionError('KUBERNETES_REDIRECT_DENIED')


def request(method, *, body=None):
    if method not in ('GET', 'PATCH'):
        raise PermissionError('METHOD_DENIED')
    token, ca = os.environ.get('ILA_DEMO_KUBE_TOKEN'), os.environ.get('ILA_DEMO_KUBE_CA')
    if not token or not ca:
        raise PermissionError('SCOPED_KUBERNETES_CREDENTIAL_REQUIRED')
    context = ssl.create_default_context(cafile=ca)
    req = Request(URL, data=json.dumps(body).encode() if body is not None else None,
        headers={'Authorization': 'Bearer ' + token, 'Accept': 'application/json',
                 'Content-Type': 'application/json-patch+json'}, method=method)
    try:
        with build_opener(ProxyHandler({}), HTTPSHandler(context=context), NoRedirect()).open(req, timeout=15) as response:
            raw = response.read(1024 * 1024 + 1)
            if response.status != 200 or len(raw) > 1024 * 1024:
                raise ValueError('RESPONSE_INVALID')
            return json.loads(raw)
    except HTTPError as error:
        raise RuntimeError('KUBERNETES_HTTP_' + str(error.code)) from None
    except (PermissionError, ValueError):
        raise
    except Exception:
        raise RuntimeError('PATCH_RESULT_UNKNOWN_NO_RESEND' if method == 'PATCH' else 'KUBERNETES_READ_FAILED') from None


def main():
    from ansible.module_utils.basic import AnsibleModule
    module = AnsibleModule(argument_spec={
        'operation': {'type': 'str', 'choices': ['READ', 'CHANGE'], 'required': True},
        'expected_service_uid': {'type': 'str', 'required': True},
        'change': {'type': 'dict', 'default': {}}}, supports_check_mode=True)
    try:
        current = request('GET')
        uid = module.params['expected_service_uid']
        if current['metadata']['uid'] != uid:
            raise PermissionError('PINNED_SERVICE_UID_CHANGED')
        if module.params['operation'] == 'READ':
            module.exit_json(changed=False, service_uid=uid,
                resource_version=current['metadata']['resourceVersion'], selector=current['spec']['selector'])
        patch = patch_for(module.params['change'], current, uid)
        if module.check_mode:
            module.exit_json(changed=True, patch_sent=False, recovery_verified=False)
        result = request('PATCH', body=patch)
        module.exit_json(changed=True, patch_sent=True, recovery_verified=False,
                         service_uid=result['metadata']['uid'], resource_version=result['metadata']['resourceVersion'])
    except Exception as error:
        code = str(error) if isinstance(error, (PermissionError, ValueError, RuntimeError)) else type(error).__name__
        if not re.fullmatch('[A-Za-z0-9_]{1,100}', code):
            code = type(error).__name__
        module.fail_json(msg=code, recovery_verified=False)


if __name__ == '__main__':
    main()
