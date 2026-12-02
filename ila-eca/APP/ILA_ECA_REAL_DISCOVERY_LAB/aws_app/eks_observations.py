"""Bounded EKS READ observations and independent, non-LLM recovery checks.

No mutation, model call, execution retry, or claim based on AWX stdout occurs
here. The caller supplies the already-authorized AWS-only EKS proxy transport.
"""
from __future__ import annotations

import base64
import copy
from datetime import datetime, timezone
from hashlib import sha256
import ipaddress
import math
from urllib.parse import quote

from ..core.artifacts import data_digest, parse_json

SCHEMA = 'ila.eca.eks-observations.v1'
NAMESPACE, SERVICE = 'ila-demo', 'web'
PROBE_INSTANCE = 'http://web.ila-demo.svc.cluster.local/'
PROBE_SELECTOR = 'probe_success{job="ila-demo",instance="' + PROBE_INSTANCE + '"}'
ALERT_SELECTOR = 'ALERTS{job="ila-demo",instance="' + PROBE_INSTANCE + '"}'
MAX_RAW_BYTES = 2 * 1024 * 1024


def _epoch(value):
    if isinstance(value, datetime):
        if value.tzinfo is None:
            raise ValueError('OBSERVATION_TIMEZONE_REQUIRED')
        result = value.timestamp()
    elif type(value) in (int, float):
        result = float(value)
    elif isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
        except ValueError:
            raise ValueError('OBSERVATION_TIMESTAMP_INVALID') from None
        if parsed.tzinfo is None:
            raise ValueError('OBSERVATION_TIMEZONE_REQUIRED')
        result = parsed.timestamp()
    else:
        raise ValueError('OBSERVATION_TIMESTAMP_INVALID')
    if not math.isfinite(result):
        raise ValueError('OBSERVATION_TIMESTAMP_INVALID')
    return result


def _iso(value):
    return datetime.fromtimestamp(_epoch(value), timezone.utc).isoformat()


RESOURCE_API = {'Service': 'v1', 'Deployment': 'apps/v1', 'Pod': 'v1', 'EndpointSlice': 'discovery.k8s.io/v1'}


def _identity(resource, kind, name=None, *, envelope=None):
    if not isinstance(resource, dict):
        raise ValueError('EKS_OBSERVATION_RESOURCE_IDENTITY_INVALID')
    expected_api = RESOURCE_API[kind]
    # Kubernetes typed list responses omit TypeMeta on their individual items.
    # The pinned list envelope supplies the type; do not add fields to or alter
    # any original item/raw response. Explicit contradictory TypeMeta is invalid.
    typed_list = (isinstance(envelope, dict) and envelope.get('kind') == kind + 'List'
                  and envelope.get('apiVersion') == expected_api and kind in {'Pod', 'EndpointSlice'})
    if (('kind' in resource and resource['kind'] != kind)
            or ('apiVersion' in resource and resource['apiVersion'] != expected_api)
            or (not typed_list and (resource.get('kind') != kind or resource.get('apiVersion') != expected_api))):
        raise ValueError('EKS_OBSERVATION_RESOURCE_IDENTITY_INVALID')
    metadata = resource.get('metadata', {}) if isinstance(resource, dict) else {}
    if (not isinstance(metadata, dict) or metadata.get('namespace') != NAMESPACE
            or not isinstance(metadata.get('name'), str) or not metadata['name']
            or not isinstance(metadata.get('uid'), str) or not metadata['uid']
            or not isinstance(metadata.get('resourceVersion'), str) or not metadata['resourceVersion']
            or (name is not None and metadata.get('name') != name)):
        raise ValueError('EKS_OBSERVATION_RESOURCE_IDENTITY_INVALID')
    return metadata


def _decode_response(value, source):
    if not isinstance(value, dict) or value.get('status') != 200:
        raise ValueError('EKS_OBSERVATION_' + source.upper() + '_HTTP_NOT_200')
    raw = value.get('raw')
    if type(raw) is not bytes or not raw or len(raw) > MAX_RAW_BYTES:
        raise ValueError('EKS_OBSERVATION_RAW_RESPONSE_INVALID')
    digest = sha256(raw).hexdigest()
    if value.get('response_sha256') != digest:
        raise ValueError('EKS_OBSERVATION_RAW_HASH_MISMATCH')
    body = parse_json(raw.decode('utf-8'), duplicate_error='EKS_OBSERVATION_DUPLICATE_KEY',
                      nonfinite_error='EKS_OBSERVATION_NONFINITE_JSON')
    if body != value.get('body') or not isinstance(body, dict):
        raise ValueError('EKS_OBSERVATION_PARSED_BODY_MISMATCH')
    _epoch(value.get('observed_at'))
    return body, {'source': source, 'http_status': 200, 'observed_at': value['observed_at'],
                  'response_sha256': digest, 'raw_base64': base64.b64encode(raw).decode('ascii')}


def _list(body, kind):
    if (not isinstance(body, dict) or body.get('kind') != kind or body.get('apiVersion') != RESOURCE_API[kind[:-4]]
            or not isinstance(body.get('items'), list)
            or not isinstance(body.get('metadata', {}), dict) or body.get('metadata', {}).get('continue')):
        raise ValueError('EKS_OBSERVATION_LIST_INCOMPLETE')
    for item in body['items']:
        _identity(item, kind[:-4], envelope=body)
    return body


def capture(proxy, *, clock=None):
    """Capture a stable Service-bracketed snapshot and all original READ bytes.

    Eight bounded GETs. Service UID/RV/selector must be unchanged across reads;
    unhealthy/empty endpoints and failed probes remain valid *observations*.
    The binding is deployment-owned configuration, never browser-provided.
    """
    clock = clock or (lambda: datetime.now(timezone.utc))
    binding = proxy.binding
    cluster = binding.get('cluster')
    if not isinstance(cluster, str) or not cluster:
        raise PermissionError('EKS_OBSERVATION_CLUSTER_BINDING_REQUIRED')
    receipts = []

    def read(name, response):
        body, receipt = _decode_response(response, name)
        receipts.append(receipt)
        return body

    service = read('service', proxy.read_kube('service', SERVICE))
    metadata = _identity(service, 'Service', SERVICE)
    expected_uid = binding.get('demo_service_uid') or binding.get('services', {}).get('ila-demo/web', {}).get('uid')
    if not expected_uid or metadata['uid'] != expected_uid:
        raise PermissionError('EKS_OBSERVATION_SERVICE_UID_CHANGED')
    deployment = read('deployment', proxy.read_kube('deployment', SERVICE))
    _identity(deployment, 'Deployment', SERVICE)
    pods = _list(read('pods', proxy.read_kube('pods')), 'PodList')
    slices = _list(read('endpoint_slices', proxy.read_kube('endpointslices')), 'EndpointSliceList')
    monitoring = {'query_time': _epoch(clock())}
    for key, query in [('probe', PROBE_SELECTOR + '[60s]'), ('sample_timestamp', 'timestamp(' + PROBE_SELECTOR + ')'),
                       ('alerts', ALERT_SELECTOR)]:
        request_path = '/api/v1/query?query=' + quote(query, safe='') + '&time=' + str(monitoring['query_time'])
        monitoring[key] = read('prometheus_' + key, proxy.product(
            'prometheus', 'GET', request_path))
        receipts[-1]['request_path'] = request_path
    last_service = read('service_after', proxy.read_kube('service', SERVICE))
    last_meta = _identity(last_service, 'Service', SERVICE)
    if (last_meta['uid'] != metadata['uid'] or last_meta['resourceVersion'] != metadata['resourceVersion']
            or last_service.get('spec', {}).get('selector') != service.get('spec', {}).get('selector')):
        raise ValueError('EKS_OBSERVATION_SERVICE_CHANGED_DURING_CAPTURE')
    captured = _iso(clock())
    if any(_epoch(r['observed_at']) > _epoch(captured) + 5 for r in receipts):
        raise ValueError('EKS_OBSERVATION_CLOCK_INCONSISTENT')
    bundle = {'schema': SCHEMA, 'captured_at': captured,
              'target_ref': 'eks:' + cluster + '/namespaces/' + NAMESPACE + '/services/' + SERVICE,
              'service': service, 'deployment': deployment, 'pods': pods,
              'endpoint_slices': slices, 'monitoring': monitoring, 'receipts': receipts}
    bundle['bundle_sha256'] = data_digest(bundle)
    return bundle


def _check_bundle(bundle):
    if not isinstance(bundle, dict) or bundle.get('schema') != SCHEMA:
        raise ValueError('EKS_OBSERVATION_BUNDLE_INVALID')
    original = {k: v for k, v in bundle.items() if k != 'bundle_sha256'}
    if data_digest(original) != bundle.get('bundle_sha256'):
        raise ValueError('EKS_OBSERVATION_BUNDLE_HASH_MISMATCH')
    _epoch(bundle.get('captured_at'))
    _identity(bundle.get('service', {}), 'Service', SERVICE)
    _identity(bundle.get('deployment', {}), 'Deployment', SERVICE)
    _list(bundle.get('pods', {}), 'PodList')
    _list(bundle.get('endpoint_slices', {}), 'EndpointSliceList')
    expected_sources = {'service', 'deployment', 'pods', 'endpoint_slices', 'prometheus_probe',
                        'prometheus_sample_timestamp', 'prometheus_alerts', 'service_after'}
    receipts = bundle.get('receipts')
    if (not isinstance(receipts, list) or any(not isinstance(r, dict) for r in receipts)
            or {r.get('source') for r in receipts} != expected_sources or len(receipts) != 8):
        raise ValueError('EKS_OBSERVATION_RECEIPTS_INCOMPLETE')
    parsed = {}
    for receipt in receipts:
        _epoch(receipt.get('observed_at'))
        raw = base64.b64decode(receipt['raw_base64'], validate=True)
        if (not raw or len(raw) > MAX_RAW_BYTES or sha256(raw).hexdigest() != receipt['response_sha256']
                or receipt.get('http_status') != 200):
            raise ValueError('EKS_OBSERVATION_RECEIPT_HASH_MISMATCH')
        parsed[receipt['source']] = parse_json(raw.decode('utf-8'), duplicate_error='EKS_OBSERVATION_DUPLICATE_KEY',
            nonfinite_error='EKS_OBSERVATION_NONFINITE_JSON')
    for key in ('service', 'deployment', 'pods', 'endpoint_slices'):
        if parsed[key] != bundle[key]:
            raise ValueError('EKS_OBSERVATION_RECEIPT_BODY_MISMATCH')
    for key in ('probe', 'sample_timestamp', 'alerts'):
        if parsed['prometheus_' + key] != bundle.get('monitoring', {}).get(key):
            raise ValueError('EKS_OBSERVATION_RECEIPT_BODY_MISMATCH')
    first, last = parsed['service'], parsed['service_after']
    if (first.get('metadata', {}).get('uid') != last.get('metadata', {}).get('uid')
            or first.get('metadata', {}).get('resourceVersion') != last.get('metadata', {}).get('resourceVersion')
            or first.get('spec', {}).get('selector') != last.get('spec', {}).get('selector')):
        raise ValueError('EKS_OBSERVATION_SERVICE_CHANGED_DURING_CAPTURE')
    return bundle


def material(bundle):
    """JSON-compatible trusted OBSERVATION content for Worker.packet()."""
    _check_bundle(bundle)
    return {'state': 'OBSERVED', 'target_ref': bundle['target_ref'], 'observed_at': bundle['captured_at'],
            'values': {k: copy.deepcopy(bundle[k]) for k in ('service', 'deployment', 'pods', 'endpoint_slices', 'monitoring')},
            'coverage': 'Bounded EKS and monitoring READ snapshot; not a diagnosis or proof of causation',
            'source_bundle_sha256': bundle['bundle_sha256'],
            'source_receipts': [{k: r[k] for k in ('source', 'http_status', 'observed_at', 'response_sha256')}
                                for r in bundle['receipts']]}


def _metric_rows(response):
    if (not isinstance(response, dict) or response.get('status') != 'success'
            or not isinstance(response.get('data'), dict)
            or response.get('data', {}).get('resultType') != 'vector'
            or not isinstance(response.get('data', {}).get('result'), list)):
        raise ValueError('RECOVERY_PROMETHEUS_RESPONSE_INVALID')
    return response['data']['result']


def _metric_value(response):
    rows = _metric_rows(response)
    if len(rows) != 1:
        raise ValueError('RECOVERY_EXACT_PROBE_REQUIRED')
    row = rows[0]
    if (not isinstance(row, dict) or not isinstance(row.get('metric'), dict)
            or row.get('metric', {}).get('job') != 'ila-demo' or row.get('metric', {}).get('instance') != PROBE_INSTANCE):
        raise ValueError('RECOVERY_PROBE_TARGET_CHANGED')
    pair = row.get('value')
    if not isinstance(pair, list) or len(pair) != 2:
        raise ValueError('RECOVERY_PROMETHEUS_SAMPLE_INVALID')
    try:
        query_time, value = float(pair[0]), float(pair[1])
    except (ValueError, TypeError):
        raise ValueError('RECOVERY_PROMETHEUS_SAMPLE_INVALID') from None
    if not math.isfinite(query_time) or not math.isfinite(value):
        raise ValueError('RECOVERY_PROMETHEUS_SAMPLE_INVALID')
    return query_time, value


def _probe_sample(response):
    """The value and timestamp must come from the same raw range sample."""
    if (not isinstance(response, dict) or response.get('status') != 'success'
            or not isinstance(response.get('data'), dict)
            or response.get('data', {}).get('resultType') != 'matrix'):
        raise ValueError('RECOVERY_RAW_PROBE_SAMPLES_REQUIRED')
    rows = response.get('data', {}).get('result')
    if not isinstance(rows, list) or len(rows) != 1:
        raise ValueError('RECOVERY_EXACT_PROBE_REQUIRED')
    row = rows[0]
    if (not isinstance(row, dict) or not isinstance(row.get('metric'), dict)
            or row.get('metric', {}).get('job') != 'ila-demo' or row.get('metric', {}).get('instance') != PROBE_INSTANCE):
        raise ValueError('RECOVERY_PROBE_TARGET_CHANGED')
    values = row.get('values')
    if not isinstance(values, list) or not values:
        raise ValueError('RECOVERY_RAW_PROBE_SAMPLES_REQUIRED')
    samples = []
    for pair in values:
        if not isinstance(pair, list) or len(pair) != 2:
            raise ValueError('RECOVERY_PROMETHEUS_SAMPLE_INVALID')
        try:
            stamp, value = float(pair[0]), float(pair[1])
        except (TypeError, ValueError):
            raise ValueError('RECOVERY_PROMETHEUS_SAMPLE_INVALID') from None
        if not math.isfinite(stamp) or not math.isfinite(value):
            raise ValueError('RECOVERY_PROMETHEUS_SAMPLE_INVALID')
        samples.append((stamp, value))
    if len({s[0] for s in samples}) != len(samples):
        raise ValueError('RECOVERY_DUPLICATE_PROBE_SAMPLE_TIME')
    return max(samples, key=lambda s: s[0])


def verify_recovery(before, after, expected_selector, finished_at, *, max_sample_age=45):
    """Verify new independent reads after AWX finished; never execute or infer.

    HOLD means identity/proof drift or invalid evidence. WAIT means controllers,
    pods, probes or alert evaluation have not yet provided sufficient fresh READ
    evidence. The caller may repeat READ verification, never the AWX mutation.
    """
    hold, wait, checks = [], [], {}
    try:
        _check_bundle(before); _check_bundle(after)
        barrier, captured = _epoch(finished_at), _epoch(after['captured_at'])
        if (type(expected_selector) is not dict or not expected_selector
                or any(type(k) is not str or not k or type(v) is not str for k, v in expected_selector.items())):
            raise ValueError('RECOVERY_EXPECTED_SELECTOR_INVALID')
        if before['target_ref'] != after['target_ref']:
            hold.append('RECOVERY_TARGET_CHANGED')
        prior, current = before['service'], after['service']
        if prior['metadata']['uid'] != current['metadata']['uid']:
            hold.append('RECOVERY_SERVICE_UID_CHANGED')
        if current.get('spec', {}).get('selector') != expected_selector:
            hold.append('RECOVERY_SELECTOR_NOT_REVIEWED_VALUE')
        if ({k: v for k, v in prior.get('spec', {}).items() if k != 'selector'}
                != {k: v for k, v in current.get('spec', {}).items() if k != 'selector'}):
            hold.append('RECOVERY_UNREVIEWED_SERVICE_SPEC_CHANGE')
        if current['metadata']['resourceVersion'] == prior['metadata']['resourceVersion']:
            wait.append('RECOVERY_SERVICE_VERSION_NOT_CHANGED')
        if captured <= barrier or any(_epoch(r['observed_at']) <= barrier for r in after['receipts']):
            wait.append('RECOVERY_READS_NOT_AFTER_AWX_FINISHED')
        checks['service_identity_and_selector'] = not hold

        deployment = after['deployment']
        desired = deployment.get('spec', {}).get('replicas')
        dep_selector = deployment.get('spec', {}).get('selector', {})
        template = deployment.get('spec', {}).get('template', {}).get('metadata', {}).get('labels', {})
        matches = dep_selector.get('matchLabels')
        if (type(desired) is not int or desired < 1 or not isinstance(matches, dict) or not matches
                or dep_selector.get('matchExpressions') or any(template.get(k) != v for k, v in matches.items())):
            hold.append('RECOVERY_DEPLOYMENT_SCOPE_UNVERIFIABLE')
            matches = {}
        status = deployment.get('status', {})
        generation = deployment['metadata'].get('generation')
        if (not matches or type(generation) is not int
                or type(status.get('observedGeneration')) is not int or status['observedGeneration'] < generation
                or any(type(status.get(k)) is not int or status[k] < desired
                       for k in ('updatedReplicas', 'readyReplicas', 'availableReplicas'))):
            wait.append('RECOVERY_DEPLOYMENT_NOT_READY')

        ready_pods, selected_pods = {}, {}
        for pod in after['pods']['items']:
            meta = _identity(pod, 'Pod', envelope=after['pods'])
            labels = meta.get('labels', {})
            if (not matches or any(labels.get(k) != v for k, v in matches.items())
                    or any(labels.get(k) != v for k, v in expected_selector.items())):
                continue
            ps = pod.get('status', {})
            ips = {p['ip'] for p in ps.get('podIPs', []) if isinstance(p, dict) and isinstance(p.get('ip'), str)}
            if isinstance(ps.get('podIP'), str): ips.add(ps['podIP'])
            try:
                for address in ips: ipaddress.ip_address(address)
            except ValueError:
                raise ValueError('RECOVERY_POD_IP_INVALID') from None
            selected_pods[meta['uid']] = (meta['name'], ips)
            if (meta.get('deletionTimestamp') or ps.get('phase') != 'Running'
                    or not any(c.get('type') == 'Ready' and c.get('status') == 'True' for c in ps.get('conditions', []))):
                continue
            if ips: ready_pods[meta['uid']] = (meta['name'], ips)
        if not ready_pods:
            wait.append('RECOVERY_SELECTED_READY_POD_NOT_FOUND')
        checks['selected_ready_pods'] = len(ready_pods)

        verified_endpoints = 0
        for item in after['endpoint_slices']['items']:
            meta = _identity(item, 'EndpointSlice', envelope=after['endpoint_slices'])
            if meta.get('labels', {}).get('kubernetes.io/service-name') != SERVICE:
                hold.append('RECOVERY_ENDPOINT_SLICE_SCOPE_CHANGED'); continue
            if not any(o.get('kind') == 'Service' and o.get('name') == SERVICE
                       and o.get('uid') == current['metadata']['uid'] for o in meta.get('ownerReferences', [])):
                hold.append('RECOVERY_ENDPOINT_SLICE_OWNER_CHANGED'); continue
            if meta.get('deletionTimestamp'):
                # A disappearing slice cannot prove current routable capacity.
                continue
            for endpoint in item.get('endpoints', []):
                conditions = endpoint.get('conditions', {})
                if (not isinstance(conditions, dict) or any(
                        key in conditions and conditions[key] is not None and type(conditions[key]) is not bool
                        for key in ('ready', 'terminating', 'serving'))):
                    hold.append('RECOVERY_ENDPOINT_CONDITIONS_INVALID'); continue
                if (conditions.get('ready') is not True or conditions.get('terminating') is True
                        or conditions.get('serving') is False):
                    continue
                ref = endpoint.get('targetRef', {})
                pod = ready_pods.get(ref.get('uid'))
                addresses = endpoint.get('addresses', [])
                selected = selected_pods.get(ref.get('uid'))
                if (ref.get('kind') == 'Pod' and ref.get('namespace') == NAMESPACE and selected is not None
                        and ref.get('name') == selected[0] and pod is None):
                    wait.append('RECOVERY_ENDPOINT_POD_NOT_READY'); continue
                if (ref.get('kind') != 'Pod' or ref.get('namespace') != NAMESPACE or pod is None
                        or ref.get('name') != pod[0] or not addresses
                        or not set(addresses) <= pod[1]):
                    hold.append('RECOVERY_READY_ENDPOINT_NOT_SELECTED_POD'); continue
                verified_endpoints += 1
        if not verified_endpoints: wait.append('RECOVERY_READY_ENDPOINT_NOT_FOUND')
        checks['verified_ready_endpoints'] = verified_endpoints

        monitoring = after['monitoring']
        query_time = _epoch(monitoring['query_time'])
        sample_time, success = _probe_sample(monitoring['probe'])
        stamp_query_time, companion_sample_time = _metric_value(monitoring['sample_timestamp'])
        if abs(stamp_query_time - query_time) > .001 or abs(companion_sample_time - sample_time) > .001:
            wait.append('RECOVERY_MONITORING_READS_NOT_SAME_SAMPLE')
        if (query_time > captured + 5 or stamp_query_time > captured + 5
                or sample_time > captured + 5 or sample_time > query_time + .001):
            hold.append('RECOVERY_MONITORING_TIME_INVALID')
        if (sample_time <= barrier or query_time <= barrier or captured - sample_time > max_sample_age
                or captured - query_time > max_sample_age or captured - stamp_query_time > max_sample_age):
            wait.append('RECOVERY_PROBE_SAMPLE_NOT_FRESH_POST_AWX')
        if success != 1:
            wait.append('RECOVERY_PROBE_NOT_SUCCESSFUL')
        alerts = _metric_rows(monitoring['alerts'])
        for row in alerts:
            metric = row.get('metric', {})
            if metric.get('job') != 'ila-demo' or metric.get('instance') != PROBE_INSTANCE:
                hold.append('RECOVERY_ALERT_TARGET_CHANGED')
            else:
                wait.append('RECOVERY_ALERT_STILL_ACTIVE')
        checks.update(probe_success=success, probe_sample_timestamp=sample_time,
                      probe_query_timestamp=query_time, awx_finished_timestamp=barrier, active_alerts=len(alerts))
    except (ValueError, TypeError, KeyError, UnicodeError, AttributeError, OverflowError) as exc:
        code = str(exc) if isinstance(exc, ValueError) and str(exc).replace('_', '').isalnum() else 'RECOVERY_OBSERVATION_INVALID'
        hold.append(code)
    reasons = list(dict.fromkeys(hold + wait))
    return {'schema': 'ila.eca.eks-independent-recovery.v1',
            'status': 'HOLD' if hold else 'WAIT' if wait else 'VERIFIED_RECOVERED',
            'reasons': reasons, 'checks': checks,
            'before_bundle_sha256': before.get('bundle_sha256') if isinstance(before, dict) else None,
            'after_bundle_sha256': after.get('bundle_sha256') if isinstance(after, dict) else None,
            'model_called': False, 'mutation_executed': False}
