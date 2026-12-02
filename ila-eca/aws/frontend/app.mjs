import { validateConfig, parseInput, MAX_FILE_BYTES, safeArtifactUrl, requestIdentity, selectedMaterials } from './common.mjs';
import { CognitoSession } from './auth.mjs';
import { inputExample } from './input-examples.mjs';

const byId = (id) => document.getElementById(id);
let config;
let session;
let caseRecords = [];
let materialRecords = [];
let pendingRequest = null;
let pendingUpload = null;
let pendingCase = null;
let currentJob = null;
let approvalTarget = null;
let pollTimer;
let generation = 0;
let caseGeneration = 0;

function message(text, kind = 'info') {
  byId('message').textContent = text;
  byId('message').dataset.kind = kind;
}

function setSignedIn(signedIn) {
  byId('identity').textContent = signedIn ? '認証済み' : '未ログイン';
  byId('login').hidden = signedIn;
  byId('logout').hidden = !signedIn;
  byId('refresh-cases').disabled = !signedIn;
  byId('refresh-repairs').disabled = !signedIn;
  byId('case').disabled = !signedIn;
  document.querySelectorAll('form button').forEach((button) => { button.disabled = !signedIn; });
}

async function api(path, { method = 'GET', body, key } = {}) {
  // Retry only explicit, transient READ responses. A POST or an unknown network
  // outcome is never automatically sent again.
  for (let attempt = 0; attempt <= 2; attempt++) {
    let token;
    try {
      token = session.accessToken();
    } catch {
      clearTimeout(pollTimer);
      session?.clear();
      setSignedIn(false);
      throw new Error('認証期限が切れました。再ログインし、案件とジョブを再取得してください。');
    }
    const headers = { authorization: `Bearer ${token}` };
    if (body !== undefined) headers['content-type'] = 'application/json';
    if (key) headers['idempotency-key'] = key;
    let result;
    try {
      result = await fetch(`${config.apiBaseUrl}${path}`, {
        method, headers, body: body === undefined ? undefined : JSON.stringify(body),
        credentials: 'omit', redirect: 'error', cache: 'no-store', referrerPolicy: 'no-referrer',
      });
    } catch {
      throw new Error('通信結果を確認できません。同じ入力で再送すると同じ依頼キーを使用します。');
    }
    const data = await result.json().catch(() => ({ error: 'API_RESPONSE_INVALID' }));
    if (result.status === 401 || (typeof data.error === 'string' && data.error.startsWith('AUTH_'))) {
      clearTimeout(pollTimer);
      session.clear();
      setSignedIn(false);
      throw new Error('認証期限が切れました。再ログインしてください。');
    }
    if (method === 'GET' && [429, 503].includes(result.status) && attempt < 2) {
      await new Promise(resolve => setTimeout(resolve, 1000));
      continue;
    }
    if (!result.ok) {
      const reason = typeof data.error === 'string' ? data.error : `API_HTTP_${result.status}`;
      throw new Error(result.status === 403 ? `${reason} — 案件への権限と、作成者とは異なるレビュー担当者かを確認してください。` : reason);
    }
    return data;
  }
}

function run(action) {
  return async (event) => {
    event?.preventDefault();
    const buttons = event?.currentTarget?.querySelectorAll?.('button') || [];
    buttons.forEach((button) => { button.disabled = true; });
    try { await action(event); }
    catch (error) { message(error.message || '処理に失敗しました。', 'error'); }
    finally {
      let valid = false;
      try { valid = !!session?.accessToken(); } catch { setSignedIn(false); }
      buttons.forEach((button) => { button.disabled = !valid; });
    }
  };
}

function selectedCase() {
  const id = byId('case').value;
  if (!id || !caseRecords.some((record) => record.case_id === id)) throw new Error('案件を選択してください。');
  return id;
}

function resetJobView() {
  ++generation;
  ++caseGeneration;
  clearTimeout(pollTimer);
  currentJob = null; approvalTarget = null;
  byId('job-id').value = '';
  byId('job-status').textContent = '';
  byId('job-detail').textContent = '';
  byId('artifacts').replaceChildren();
  byId('review').hidden = true;
}

function jobStatus(job) {
  if (job.status === 'AWAITING_REVIEW' && job.result_sha256) return '成果物を保存済み（成果物レビュー待ち）';
  if (job.status === 'HOLD' && job.result_sha256) return '成果物保存済み（成果物レビュー工程は停止）';
  return ({ ACCEPTED: '受付済み', QUEUED: '処理待ち', RUNNING: '処理中', VALIDATING: '検証中',
    HOLD: '確認が必要なため停止', UNKNOWN: '結果不明・自動再送なし', AUTHORIZED_NO_EXECUTION: '成果物レビュー済み',
    REVIEWED: '成果物レビュー済み' })[job.status] || job.status;
}

async function loadCases(preferred) {
  const result = await api('/cases');
  caseRecords = result.cases || [];
  const select = byId('case');
  select.replaceChildren(new Option('案件を選択してください', ''));
  for (const record of caseRecords) select.add(new Option(record.title || record.case_id, record.case_id));
  if (preferred && caseRecords.some((record) => record.case_id === preferred)) select.value = preferred;
  materialRecords = [];
  resetJobView();
  byId('materials').replaceChildren();
  byId('case-jobs').replaceChildren();
  message(`${caseRecords.length}件の案件を取得しました。`);
  byId('case-repairs').replaceChildren();
  if (select.value) await loadCaseContents();
}

function currentCase(id, expected) {
  return byId('case').value === id && caseGeneration === expected;
}

async function loadCaseContents() {
  const id = selectedCase(), expected = caseGeneration;
  // The existing API Lambda has two concurrent slots. One case refresh must
  // not consume three of them at once; jobs include their job/artifact reads.
  for (const load of [loadMaterials, loadCaseJobs, loadRepairs]) {
    if (!currentCase(id, expected)) return;
    try { await load(id, expected); }
    catch (error) { if (currentCase(id, expected)) throw error; return; }
  }
  if (currentCase(id, expected)) message('選択案件の資料・成果物・復旧状態を取得しました。');
}

function renderMaterials() {
  const container = byId('materials');
  container.replaceChildren();
  for (const record of materialRecords) {
    const label = document.createElement('label');
    label.className = 'material';
    const input = document.createElement('input');
    input.type = 'checkbox'; input.value = record.material_id; input.checked = true;
    const text = document.createElement('span');
    text.textContent = `${record.name || record.material_id} · SHA256 ${record.sha256}`;
    label.append(input, text); container.append(label);
  }
}

async function loadMaterials(id = selectedCase(), expected = caseGeneration) {
  const result = await api(`/cases/${encodeURIComponent(id)}/materials`);
  if (!currentCase(id, expected)) return;
  materialRecords = result.materials || [];
  renderMaterials();
}

async function loadCaseJobs(id = selectedCase(), expected = caseGeneration) {
  const result = await api(`/cases/${encodeURIComponent(id)}/jobs`);
  if (!currentCase(id, expected)) return;
  const container = byId('case-jobs'); container.replaceChildren();
  const jobs = result.jobs || [];
  for (const job of jobs) {
    const button = document.createElement('button'); button.type = 'button';
    button.textContent = `${job.route === 'C' ? '原因調査' : job.route === 'G' ? '設計案' : job.route} / 版 ${job.revision} / ${jobStatus(job)}`;
    button.addEventListener('click', run(async () => {
      byId('job-id').value = job.job_id;
      await loadJob(job.job_id, ++generation);
    }));
    container.append(button);
  }
  if (!currentJob && jobs.length && currentCase(id, expected)) {
    byId('job-id').value = jobs[0].job_id;
    await loadJob(jobs[0].job_id, ++generation);
  }
}

function submission(previous, identity) {
  return previous?.identity === identity ? previous : { identity, key: crypto.randomUUID() };
}

function paragraph(parent, label, value) {
  if (value === undefined || value === null || value === '') return;
  const element = document.createElement('p');
  element.textContent = label ? `${label}：${value}` : String(value);
  parent.append(element);
}

function repairStatus(repair) {
  if (repair.review && repair.review.mode !== 'GITLAB_NATIVE_APPROVAL') return '旧方式の記録（承認・実行は停止）';
  return ({ PLAN_ACCEPTED: '対応計画を受付', PLAN_RUNNING: '対応計画を作成中', PLAN_VALIDATED: '対応計画を検証済み',
    PUBLISH_RESERVED: 'レビュー資料を送付中', MR_RESERVED: 'GitLabレビューを準備中',
    AWAITING_CHANGE_REVIEW: 'GitLabの承認待ち', REVIEW_CHECKING: 'GitLabの承認を確認中',
    EXECUTION_REQUESTED: '承認を確認・実行準備中', EXECUTION_CHECKING: '変更直前の対象・承認を再確認中',
    LAUNCH_RESERVED: '変更対象を予約済み', AWX_RUNNING: 'AWXで復旧処理中', AWX_SUCCEEDED: 'AWX完了・復旧確認中',
    VERIFIED_RECOVERED: '復旧を確認しました', HOLD: '確認が必要なため停止',
    UNKNOWN: '結果不明・自動再送なし', PLAN_UNKNOWN: '計画の結果不明・自動再送なし',
    FAILED: '処理を停止', INTERRUPTED: '処理を中断' })[repair.status] || repair.status;
}

function renderRepair(repair) {
  const row = document.createElement('article'); row.className = 'repair-card';
  const nativeApproval = repair.review?.mode === 'GITLAB_NATIVE_APPROVAL';
  const legacy = Boolean(repair.review && !nativeApproval);
  row.dataset.state = repair.status; row.dataset.legacy = String(legacy);
  const title = document.createElement('h3'); title.className = 'repair-status'; title.textContent = repairStatus(repair); row.append(title);
  paragraph(row, '', `調査版 ${repair.parent_revision} の対応記録`);
  paragraph(row, '保存された更新時刻', repair.updated_at);
  if (repair.plan) {
    paragraph(row, '提案時点の対応理由（原文）', repair.plan.reason);
    const selector = repair.plan.selector;
    if (selector && typeof selector === 'object' && !Array.isArray(selector)) {
      const labels = Object.entries(selector).map(([key, value]) => `${key}=${value}`).join('、');
      if (labels) paragraph(row, 'Serviceの変更後selector', labels);
    }
    paragraph(row, '確認方法', repair.plan.verification);
    paragraph(row, '切戻し方針', repair.plan.rollback);
  }
  if (repair.review) {
    paragraph(row, '', `GitLab MR !${repair.review.iid}`);
    if (legacy) {
      paragraph(row, '', '旧コメント承認方式は廃止しました。DB上の状態は過去の記録で、現在の承認待ちとしては扱いません。現在の対象を再検証したGitLab標準Approve方式のレビューを使用します。');
    } else if (repair.gitlab_decision?.mode === 'GITLAB_NATIVE_APPROVAL') {
      paragraph(row, '承認記録', `GitLab標準Approve / 承認者 ID ${repair.gitlab_decision.reviewer_id}`);
      paragraph(row, '本人の承認時刻', repair.gitlab_decision.approved_at);
    } else if (repair.status === 'AWAITING_CHANGE_REVIEW') {
      paragraph(row, '', `GitLab MRの標準「Approve」ボタンで承認してください。本体が個別承認者・現在のメンバー権限・対象manifest/commitを再照合し、自動で反映します。承認期限: ${repair.review_expires_at || '詳細を確認'}。状態確認の待機間隔は30秒です。`);
    }
  }
  if (repair.awx_job_id) paragraph(row, '復旧処理', `AWX job ${repair.awx_job_id}`);
  const verification = repair.verification;
  if (verification) {
    const heading = document.createElement('h4'); heading.textContent = '保存済みの独立した復旧確認'; row.append(heading);
    const checks = verification.checks || {};
    const number = value => typeof value === 'number' && Number.isFinite(value) ? value : '未取得';
    const count = value => typeof value === 'number' && Number.isFinite(value) ? `${value}件` : '未取得';
    const list = document.createElement('ul'); list.className = 'repair-checks';
    for (const text of [`Ready Pod：${count(checks.selected_ready_pods)}`,
      `Ready Endpoint：${count(checks.verified_ready_endpoints)}`,
      `HTTP監視（probe_success）：${number(checks.probe_success)}`, `対象アラート：${count(checks.active_alerts)}`]) {
      const item = document.createElement('li'); item.textContent = text; list.append(item);
    }
    row.append(list);
    if (typeof checks.probe_sample_timestamp === 'number' && typeof checks.awx_finished_timestamp === 'number'
        && checks.probe_sample_timestamp > checks.awx_finished_timestamp) paragraph(row, '', 'AWX終了後の新しい監視サンプルで確認しています。');
    if (verification.model_called === false) paragraph(row, '', '復旧確認は読み取りと決定論的な検査で実施（LLM呼出しなし）。');
    if (verification.status !== 'VERIFIED_RECOVERED') paragraph(row, '確認状態', verification.status === 'WAIT' ? '新しい観測を待機中' : '復旧条件を未確認・要確認');
  }
  paragraph(row, '停止・確認理由', repair.error_code);
  const evidence = document.createElement('details'); const evidenceTitle = document.createElement('summary');
  evidenceTitle.textContent = '承認対象・実行ID・ハッシュ'; evidence.append(evidenceTitle);
  paragraph(evidence, 'repair ID', repair.repair_id);
  paragraph(evidence, 'DB上の状態', repair.status);
  paragraph(evidence, 'GitLab commit', repair.review?.commit);
  paragraph(evidence, 'manifest SHA256', repair.manifest_sha256);
  paragraph(evidence, '承認者 ID', repair.gitlab_decision?.reviewer_id);
  paragraph(evidence, '承認の照合時刻', repair.gitlab_decision?.checked_at);
  paragraph(evidence, '承認system note ID', repair.gitlab_decision?.system_note_id);
  paragraph(evidence, 'Step Functions実行', repair.execution_arn);
  if (verification?.checks) {
    paragraph(evidence, 'AWX終了epoch', verification.checks.awx_finished_timestamp);
    paragraph(evidence, '監視sample epoch', verification.checks.probe_sample_timestamp);
    paragraph(evidence, '監視query epoch', verification.checks.probe_query_timestamp);
  }
  row.append(evidence);
  const detail = document.createElement('details'); const summary = document.createElement('summary');
  summary.textContent = '原データ（技術的な詳細）'; const raw = document.createElement('pre');
  raw.textContent = JSON.stringify({ plan: repair.plan, verification }, null, 2);
  detail.append(summary, raw); row.append(detail);
  return row;
}

async function loadRepairs(id = selectedCase(), expected = caseGeneration) {
  const result = await api(`/cases/${encodeURIComponent(id)}/repairs`);
  if (!currentCase(id, expected)) return;
  const container = byId('case-repairs'); container.replaceChildren();
  for (const repair of result.repairs || []) {
    container.append(renderRepair(repair));
  }
  if (!container.childElementCount) container.textContent = 'この案件の復旧要求はまだありません。';
  message('保存済みの復旧状態を取得しました。');
}

function renderArtifacts(result, job) {
  const container = byId('artifacts');
  container.replaceChildren();
  approvalTarget = null;
  byId('review').hidden = true;
  for (const artifact of result.artifacts || []) {
    const row = document.createElement('div'); row.className = 'artifact';
    const title = document.createElement('p'); title.textContent = artifact.name;
    const digest = document.createElement('p'); digest.textContent = `版 ${artifact.revision} · SHA256 ${artifact.sha256}`;
    const link = document.createElement('a'); link.className = 'download'; link.textContent = '成果物を開く';
    link.href = safeArtifactUrl(artifact.url); link.target = '_blank'; link.rel = 'noopener noreferrer';
    row.append(title, digest, link); container.append(row);
  }
  if (result.revision === job.revision && /^[a-f0-9]{64}$/.test(result.artifact_sha256 || '')
      && result.artifact_sha256 === job.result_sha256 && result.result_sha256 === job.result_sha256) {
    approvalTarget = { revision: job.revision, artifact_sha256: result.artifact_sha256 };
  }
  if (approvalTarget && job.status === 'AWAITING_REVIEW') {
    byId('approval-target').textContent = `対象: 版 ${approvalTarget.revision} / 成果物・原応答を束ねるmanifest SHA256 ${approvalTarget.artifact_sha256}。各成果物のハッシュと内容を確認してから記録してください。`;
    byId('review').hidden = false;
  }
}

async function loadJob(id, expectedGeneration) {
  clearTimeout(pollTimer);
  const result = await api(`/jobs/${encodeURIComponent(id)}`);
  if (expectedGeneration !== generation) return;
  currentJob = result.job || result;
  if (currentJob.case_id !== selectedCase()) {
    resetJobView(); throw new Error('選択案件に属するジョブを取得してください。');
  }
  byId('job-status').textContent = `${currentJob.route === 'C' ? '原因調査' : currentJob.route === 'G' ? '設計案' : 'ジョブ'} / 版 ${currentJob.revision} / ${jobStatus(currentJob)}`;
  byId('job-detail').textContent = JSON.stringify(currentJob, null, 2);
  byId('review').hidden = true;
  byId('artifacts').replaceChildren();
  if (currentJob.result_sha256) {
    const artifacts = await api(`/jobs/${encodeURIComponent(id)}/artifacts`);
    if (expectedGeneration !== generation) return;
    renderArtifacts(artifacts, currentJob);
  }
  if (['ACCEPTED', 'QUEUED', 'RUNNING', 'VALIDATING'].includes(currentJob.status)) {
    pollTimer = setTimeout(() => { loadJob(id, expectedGeneration).catch((error) => message(error.message, 'error')); }, 5000);
  }
}

// Login must not use run(): its final accessToken() check clears the pending
// PKCE record before the browser leaves this page for Cognito.
byId('login').addEventListener('click', async (event) => {
  event.preventDefault();
  const button = event.currentTarget;
  if (button.disabled) return;
  button.disabled = true;
  try {
    if (!session) throw new Error('設定が利用できません。');
    await session.login();
  } catch (error) {
    message(error.message || 'ログインを開始できませんでした。', 'error');
    button.disabled = false;
  }
});
byId('logout').addEventListener('click', () => { clearTimeout(pollTimer); session?.logout(); });
byId('refresh-cases').addEventListener('click', run(() => loadCases(byId('case').value)));
byId('refresh-repairs').addEventListener('click', run(() => loadRepairs()));
byId('case').addEventListener('change', run(async () => {
  resetJobView();
  materialRecords = []; byId('materials').replaceChildren();
  byId('case-jobs').replaceChildren();
  byId('case-repairs').replaceChildren();
  if (byId('case').value) await loadCaseContents();
}));
byId('example-g').textContent = inputExample('G');
byId('example-c').textContent = inputExample('C');
byId('insert-example').addEventListener('click', () => {
  const input = byId('request-input');
  if (input.value.trim()) {
    message('入力済みの内容を保持しました。例は「入力形式と記入例」で参照できます。挿入する場合は入力欄を空にしてください。');
    return;
  }
  input.value = inputExample(byId('route').value);
  input.focus();
  message('編集用の例を挿入しました。【記入】・対象名・日時を依頼に合わせて変更してください。送信はまだ行っていません。');
});
byId('new-case').addEventListener('submit', run(async () => {
  const body = { title: byId('case-title').value, security_domain: 'SYNTHETIC_ONLINE' };
  pendingCase = submission(pendingCase, JSON.stringify(body));
  const result = await api('/cases', { method: 'POST', body, key: pendingCase.key });
  await loadCases(result.case_id || result.case?.case_id);
}));
byId('upload').addEventListener('submit', run(async () => {
  const id = selectedCase(); const file = byId('material-file').files[0];
  if (!file || file.size > MAX_FILE_BYTES) throw new Error('2 MiB以下の資料を指定してください。');
  const bytes = new Uint8Array(await file.arrayBuffer());
  try { new TextDecoder('utf-8', { fatal: true }).decode(bytes); } catch { throw new Error('資料はUTF-8テキストで登録してください。'); }
  let binary = ''; for (let start = 0; start < bytes.length; start += 0x8000) binary += String.fromCharCode(...bytes.subarray(start, start + 0x8000));
  const body = { name: file.name, kind: byId('material-kind').value, content_base64: btoa(binary) };
  pendingUpload = submission(pendingUpload, requestIdentity(id, body));
  await api(`/cases/${encodeURIComponent(id)}/materials`, { method: 'POST', body, key: pendingUpload.key });
  await loadMaterials(); message('資料の原文とハッシュを登録しました。');
}));
byId('new-job').addEventListener('submit', run(async () => {
  const id = selectedCase();
  if (byId('request-input').value.includes('【記入】') || byId('request-input').value.includes('REPLACE_TARGET_REF')) {
    throw new Error('入力例の【記入】と対象名を編集し、日時も確認してから送信してください。');
  }
  const selected = new Set([...byId('materials').querySelectorAll('input:checked')].map((element) => element.value));
  const body = { route: byId('route').value, input: parseInput(byId('request-input').value),
    materials: selectedMaterials(materialRecords.filter((record) => selected.has(record.material_id))) };
  pendingRequest = submission(pendingRequest, requestIdentity(id, body));
  const result = await api(`/cases/${encodeURIComponent(id)}/jobs`, { method: 'POST', body, key: pendingRequest.key });
  const idValue = result.job_id || result.job?.job_id;
  if (!idValue) throw new Error('API_JOB_ID_REQUIRED');
  byId('job-id').value = idValue;
  message('依頼を受け付けました。処理状態を取得します。');
  await loadCaseJobs();
  await loadJob(idValue, ++generation);
}));
byId('find-job').addEventListener('submit', run(async () => {
  const id = byId('job-id').value;
  if (!/^[A-Za-z0-9_.-]+$/.test(id)) throw new Error('ジョブIDの形式が不正です。');
  await loadJob(id, ++generation);
}));
byId('review').addEventListener('submit', run(async () => {
  if (!approvalTarget || !currentJob) throw new Error('最新の承認対象を取得してください。');
  const id = currentJob.job_id;
  await api(`/jobs/${encodeURIComponent(id)}/approval`, { method: 'POST',
    body: { ...approvalTarget, decision: byId('review-decision').value }, key: crypto.randomUUID() });
  message('表示していた版・ハッシュへのレビューを記録しました。構築・変更は実行していません。');
  await loadJob(id, ++generation);
}));

try {
  const response = await fetch('./config.json', { cache: 'no-store', credentials: 'omit' });
  if (!response.ok) throw new Error('CONFIG_FILE_REQUIRED');
  config = validateConfig(await response.json(), location.origin);
  session = new CognitoSession(config);
  const signedIn = await session.finishLogin();
  setSignedIn(signedIn);
  if (signedIn) await loadCases(); else message('Cognitoでログインすると、権限のある案件を表示します。');
} catch (error) {
  setSignedIn(false); message(error.message, 'error');
}
