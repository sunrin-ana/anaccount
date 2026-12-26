import { sendRequest, basicAuth, describeFailure, isAuthFailure, authFailureHint } from './api.js';
import { state, setBearerToken } from './state.js';
import { toast } from './ui.js';
import { escapeHtml, copyText, formatBytes, prettyJson, looksLikeJsonObject } from './util.js';

const PRESETS = [
    {
        id: 'session',
        category: '콘솔',
        label: '세션 상태 확인',
        method: 'GET',
        path: '/api/console/session',
        auth: 'session',
        hint: '현재 Google 로그인 세션 정보를 확인합니다.',
    },
    {
        id: 'clients-list',
        category: 'OAuth 관리',
        label: '클라이언트 목록 조회',
        method: 'GET',
        path: '/api/mgnt/oauth/clients',
        auth: 'mastercode',
        hint: '등록된 OAuth 클라이언트 목록을 조회합니다. 마스터코드 인증이 필요합니다.',
    },
    {
        id: 'user-me',
        category: '사용자',
        label: '내 정보 조회 (/api/user/me)',
        method: 'GET',
        path: '/api/user/me',
        auth: 'bearer',
        hint: '사용자 Access Token(Bearer)으로 현재 사용자 정보를 조회합니다. 서비스 토큰은 거절됩니다.',
    },
    {
        id: 'perm-check',
        category: '권한 (Anamericano)',
        label: '권한 확인 (/check)',
        method: 'POST',
        path: '/api/anamericano/check',
        auth: 'session',
        body: {
            subject_type: 'user',
            subject_id: 'alice',
            relation: 'owner',
            object_namespace: 'announcement',
            object_id: '123',
        },
        hint: '주체가 객체에 대해 관계를 가지는지 확인합니다. Google 로그인 세션 또는 사용자 토큰이 필요합니다.',
    },
    {
        id: 'perm-write',
        category: '권한 (Anamericano)',
        label: '권한 부여 (/write)',
        method: 'POST',
        path: '/api/anamericano/write',
        auth: 'session',
        body: {
            object_namespace: 'announcement',
            object_id: '123',
            relation: 'viewer',
            subject_type: 'user',
            subject_id: 'alice',
        },
        hint: '권한 관계를 추가합니다. MASTERCODE 또는 객체의 owner만 가능합니다(세션/사용자 토큰 사용, 관리자는 mastercode로 변경).',
    },
    {
        id: 'perm-delete',
        category: '권한 (Anamericano)',
        label: '권한 삭제 (/delete)',
        method: 'DELETE',
        path: '/api/anamericano/delete',
        auth: 'session',
        body: {
            object_namespace: 'announcement',
            object_id: '123',
            relation: 'viewer',
            subject_type: 'user',
            subject_id: 'alice',
        },
        hint: '권한 관계를 삭제합니다. owner 관계는 MASTERCODE만 삭제할 수 있습니다.',
    },
    {
        id: 'perm-read',
        category: '권한 (Anamericano)',
        label: '객체 권한 조회 (/read)',
        method: 'GET',
        path: '/api/anamericano/read/announcement/123',
        auth: 'session',
        hint: '객체에 저장된 모든 권한 관계를 조회합니다.',
    },
    {
        id: 'perm-expand',
        category: '권한 (Anamericano)',
        label: '관계 확장 (/expand)',
        method: 'GET',
        path: '/api/anamericano/expand/announcement/123/owner',
        auth: 'session',
        hint: '특정 관계를 가진 주체 집합을 확장 조회합니다. 객체에 관계가 있는 사용자만 가능합니다.',
    },
    {
        id: 'perm-list',
        category: '권한 (Anamericano)',
        label: '주체 기준 목록 (/list)',
        method: 'GET',
        path: '/api/anamericano/list/user/alice/owner/announcement',
        auth: 'session',
        hint: '주체가 관계를 가지는 객체 목록을 조회합니다.',
    },
    {
        id: 'owner-bootstrap',
        category: '서비스 (Owner API)',
        label: 'Owner 등록',
        method: 'POST',
        path: '/api/anamericano/owner',
        auth: 'bearer',
        body: {
            object_namespace: 'announcement',
            object_id: '123',
            subject_type: 'user',
            subject_id: 'alice',
        },
        hint: 'Client Credentials 서비스 토큰으로 namespace의 첫 owner를 등록합니다. permission:owner:{namespace} scope가 필요합니다.',
    },
    {
        id: 'owner-delete',
        category: '서비스 (Owner API)',
        label: 'Owner 삭제',
        method: 'DELETE',
        path: '/api/anamericano/owner',
        auth: 'bearer',
        body: {
            object_namespace: 'announcement',
            object_id: '123',
            subject_type: 'user',
            subject_id: 'alice',
        },
        hint: '서비스 토큰으로 owner 관계를 삭제합니다.',
    },
];

let els = {};
let issuingToken = false;
let sending = false;
let lastResponse = null;
let lastResponseBodyText = '';

export function initExplorer() {
    els = {
        presetSelect: document.getElementById('preset-select'),
        presetHint: document.getElementById('preset-hint'),
        authMode: document.getElementById('auth-mode'),
        authHint: document.getElementById('auth-mode-hint'),
        bearerField: document.getElementById('bearer-field'),
        bearerInput: document.getElementById('bearer-token-input'),
        method: document.getElementById('request-method'),
        path: document.getElementById('request-path'),
        body: document.getElementById('request-body'),
        bodyState: document.getElementById('body-json-state'),
        formatBody: document.getElementById('format-body-btn'),
        headers: document.getElementById('request-headers'),
        send: document.getElementById('send-request-btn'),
        reset: document.getElementById('reset-request-btn'),
        responseEmpty: document.getElementById('response-empty'),
        responseContent: document.getElementById('response-content'),
        responseDesc: document.getElementById('response-desc'),
        responseStatus: document.getElementById('response-status'),
        responseDuration: document.getElementById('response-duration'),
        responseSize: document.getElementById('response-size'),
        responseUrl: document.getElementById('response-url'),
        responseHint: document.getElementById('response-hint'),
        responseBodyPane: document.getElementById('response-body-pane'),
        responseHeadersPane: document.getElementById('response-headers-pane'),
        responseTabs: [...document.querySelectorAll('[data-response-tab]')],
        copyResponse: document.getElementById('copy-response-btn'),
        tokenClientId: document.getElementById('token-client-id'),
        tokenClientSecret: document.getElementById('token-client-secret'),
        tokenScope: document.getElementById('token-scope'),
        issueToken: document.getElementById('issue-token-btn'),
        tokenResult: document.getElementById('token-result'),
        clientIdOptions: document.getElementById('client-id-options'),
        tokenScopeOptions: document.getElementById('token-scope-options'),
    };

    buildPresetOptions();
    els.bearerInput.value = state.bearerToken;
    els.presetSelect.value = PRESETS[0].id;
    applyPreset(PRESETS[0].id);

    els.presetSelect.addEventListener('change', () => {
        els.headers.value = '{}';
        applyPreset(els.presetSelect.value);
    });
    els.authMode.addEventListener('change', syncAuthUi);
    els.bearerInput.addEventListener('input', () => {
        setBearerToken(els.bearerInput.value.trim());
    });
    els.body.addEventListener('input', updateBodyState);
    els.method.addEventListener('change', () => {
        if (els.method.value === 'GET' || els.method.value === 'HEAD') {
            els.bodyState.textContent = '';
            els.bodyState.className = 'json-state';
        } else {
            updateBodyState();
        }
    });

    els.formatBody.addEventListener('click', () => {
        const text = els.body.value.trim();
        if (!text) return;
        try {
            els.body.value = prettyJson(JSON.parse(text));
            updateBodyState();
        } catch (error) {
            toast(`JSON을 정리할 수 없습니다: ${error.message}`, 'error');
        }
    });

    els.send.addEventListener('click', sendCurrentRequest);
    els.reset.addEventListener('click', resetRequest);
    els.copyResponse.addEventListener('click', async () => {
        if (!lastResponse) return;
        if (await copyText(lastResponseBodyText)) {
            toast('응답 본문을 복사했습니다.', 'success', 1800);
        } else {
            toast('클립보드에 복사하지 못했습니다.', 'error');
        }
    });

    els.responseTabs.forEach((tab) => {
        tab.addEventListener('click', () => selectResponseTab(tab.dataset.responseTab));
    });

    els.issueToken.addEventListener('click', issueToken);
    els.tokenScope.addEventListener('keydown', (event) => {
        if (event.key === 'Enter') {
            event.preventDefault();
            issueToken();
        }
    });
    els.tokenClientSecret.addEventListener('keydown', (event) => {
        if (event.key === 'Enter') {
            event.preventDefault();
            issueToken();
        }
    });

    document.addEventListener('clients:loaded', (event) => {
        updateClientDatalists(event.detail || []);
    });

    return {
        prefillClient,
        onMasterCodeChange: syncAuthUi,
    };
}

function buildPresetOptions() {
    const groups = new Map();
    for (const preset of PRESETS) {
        if (!groups.has(preset.category)) groups.set(preset.category, []);
        groups.get(preset.category).push(preset);
    }
    let html = '<option value="">직접 입력</option>';
    for (const [category, presets] of groups) {
        html += `<optgroup label="${escapeHtml(category)}">`;
        html += presets.map((preset) => (
            `<option value="${escapeHtml(preset.id)}">${escapeHtml(preset.label)}</option>`
        )).join('');
        html += '</optgroup>';
    }
    els.presetSelect.innerHTML = html;
}

function applyPreset(id) {
    const preset = PRESETS.find((item) => item.id === id);
    if (!preset) {
        els.presetHint.textContent = '프리셋 없이 직접 요청을 작성합니다.';
        return;
    }
    els.method.value = preset.method;
    els.path.value = preset.path;
    els.authMode.value = preset.auth;
    els.body.value = preset.body ? prettyJson(preset.body) : '';
    els.presetHint.textContent = preset.hint || '';
    syncAuthUi();
    updateBodyState();
}

function updateClientDatalists(clients) {
    els.clientIdOptions.innerHTML = clients.map((client) => (
        `<option value="${escapeHtml(client.id)}">${escapeHtml(client.name || '')}</option>`
    )).join('');

    const scopes = new Set();
    for (const client of clients) {
        for (const scope of client.scopes || []) scopes.add(scope);
    }
    els.tokenScopeOptions.innerHTML = [...scopes]
        .sort((a, b) => a.localeCompare(b))
        .map((scope) => `<option value="${escapeHtml(scope)}"></option>`)
        .join('');
}

function syncAuthUi() {
    const mode = els.authMode.value;
    els.bearerField.hidden = mode !== 'bearer';
    const hints = {
        session: '현재 브라우저의 Google 로그인 세션 쿠키를 함께 전송합니다.',
        bearer: 'Authorization: Bearer <토큰> 헤더를 전송합니다.',
        mastercode: state.masterCode
            ? 'Authorization: AnAMasterCode <마스터코드> 헤더를 전송합니다.'
            : '마스터코드가 비어 있습니다. 사이드바에서 입력해 주세요.',
        none: '인증 헤더 없이 요청합니다.',
    };
    els.authHint.textContent = hints[mode] || '';
}

function updateBodyState() {
    const text = els.body.value.trim();
    if (els.method.value === 'GET' || els.method.value === 'HEAD') {
        els.bodyState.textContent = '';
        els.bodyState.className = 'json-state';
        els.bodyState.title = '';
        return;
    }
    if (!text) {
        els.bodyState.textContent = '';
        els.bodyState.className = 'json-state';
        els.bodyState.title = '';
        return;
    }
    try {
        JSON.parse(text);
        els.bodyState.textContent = '유효한 JSON';
        els.bodyState.className = 'json-state is-valid';
        els.bodyState.title = '';
    } catch (error) {
        els.bodyState.textContent = 'JSON 오류';
        els.bodyState.className = 'json-state is-invalid';
        els.bodyState.title = error.message;
    }
}

function prefillClient(clientId) {
    els.tokenClientId.value = clientId || '';
    els.tokenClientSecret.value = '';
    els.tokenResult.hidden = true;
    els.tokenResult.innerHTML = '';
    els.tokenClientSecret.focus();
}

async function issueToken() {
    if (issuingToken) return;
    const clientId = els.tokenClientId.value.trim();
    const clientSecret = els.tokenClientSecret.value.trim();
    const scope = els.tokenScope.value.trim();

    if (!clientId || !clientSecret) {
        toast('Client ID와 Client Secret을 모두 입력해 주세요.', 'warning');
        (!clientId ? els.tokenClientId : els.tokenClientSecret).focus();
        return;
    }

    issuingToken = true;
    els.issueToken.disabled = true;
    els.issueToken.textContent = '발급 중...';
    try {
        const params = new URLSearchParams({ grant_type: 'client_credentials' });
        if (scope) params.set('scope', scope);

        const result = await sendRequest({
            method: 'POST',
            path: '/oauth2/token',
            auth: 'none',
            headers: { Authorization: basicAuth(clientId, clientSecret) },
            body: params,
        });

        if (result.ok && result.json && typeof result.json.access_token === 'string') {
            const token = result.json.access_token;
            setBearerToken(token);
            els.bearerInput.value = token;
            els.authMode.value = 'bearer';
            syncAuthUi();
            renderTokenSuccess(result.json);
            toast('토큰이 발급되었습니다. 인증 방식이 Bearer로 설정되었습니다.', 'success');
        } else {
            renderTokenError(result);
        }
    } catch (error) {
        renderTokenError({ networkError: true, error: error?.message || String(error), status: 0 });
    } finally {
        issuingToken = false;
        els.issueToken.disabled = false;
        els.issueToken.textContent = '토큰 발급';
    }
}

function renderTokenSuccess(payload) {
    const token = payload.access_token;
    const expiresIn = Number(payload.expires_in);
    const meta = [
        payload.token_type || 'Bearer',
        Number.isFinite(expiresIn) && expiresIn > 0 ? `${formatDuration(expiresIn)} 유효` : '',
        payload.scope ? `scope: ${payload.scope}` : '',
    ].filter(Boolean).join(' · ');

    els.tokenResult.hidden = false;
    els.tokenResult.classList.remove('is-error');
    els.tokenResult.innerHTML = `
        <div class="token-result-head">
            <strong>토큰이 발급되었습니다</strong>
            <span>${escapeHtml(meta)}</span>
        </div>
        <div class="token-value">${escapeHtml(token)}</div>
        <div class="token-actions">
            <button type="button" class="btn btn-ghost btn-sm" data-token-copy>토큰 복사</button>
            <button type="button" class="btn btn-outline btn-sm" data-token-use>Bearer 토큰으로 사용</button>
        </div>`;

    const copyButton = els.tokenResult.querySelector('[data-token-copy]');
    copyButton?.addEventListener('click', async () => {
        if (await copyText(token)) {
            toast('토큰을 복사했습니다.', 'success', 1800);
        } else {
            toast('클립보드에 복사하지 못했습니다.', 'error');
        }
    });
    const useButton = els.tokenResult.querySelector('[data-token-use]');
    useButton?.addEventListener('click', () => {
        setBearerToken(token);
        els.bearerInput.value = token;
        els.authMode.value = 'bearer';
        syncAuthUi();
        toast('Bearer 토큰으로 설정했습니다.', 'success');
    });
}

function renderTokenError(result) {
    let message = describeFailure(result);
    if (isAuthFailure(result) || result.status === 400) {
        message += '\nClient ID/Secret과 클라이언트에 등록된 scope를 확인해 주세요.';
    } else if (result.networkError) {
        message = '토큰 엔드포인트에 연결하지 못했습니다.';
    }
    els.tokenResult.hidden = false;
    els.tokenResult.classList.add('is-error');
    els.tokenResult.innerHTML = `
        <div class="token-result-head">
            <strong>토큰 발급 실패</strong>
        </div>
        <div class="token-value">${escapeHtml(message)}</div>`;
}

function formatDuration(totalSeconds) {
    const seconds = Math.max(0, Math.round(totalSeconds));
    if (seconds >= 3600) {
        const hours = Math.floor(seconds / 3600);
        const minutes = Math.floor((seconds % 3600) / 60);
        return minutes ? `${hours}시간 ${minutes}분` : `${hours}시간`;
    }
    if (seconds >= 60) {
        const minutes = Math.floor(seconds / 60);
        const rest = seconds % 60;
        return rest ? `${minutes}분 ${rest}초` : `${minutes}분`;
    }
    return `${seconds}초`;
}

function setSending(value) {
    sending = value;
    els.send.disabled = value;
    els.send.textContent = value ? '요청 중...' : '요청 보내기';
}

async function sendCurrentRequest() {
    if (sending) return;
    const method = els.method.value;
    const path = els.path.value.trim();
    const authMode = els.authMode.value;
    if (!path) {
        toast('요청 URL(경로)을 입력해 주세요.', 'warning');
        els.path.focus();
        return;
    }

    const allowsBody = method !== 'GET' && method !== 'HEAD';
    let body;
    if (allowsBody) {
        const bodyText = els.body.value.trim();
        if (bodyText) {
            try {
                body = JSON.parse(bodyText);
            } catch (error) {
                toast(`요청 본문 JSON이 올바르지 않습니다: ${error.message}`, 'error');
                els.body.focus();
                return;
            }
        }
    }

    let extraHeaders = {};
    const headersText = els.headers.value.trim();
    if (headersText) {
        try {
            const parsed = JSON.parse(headersText);
            if (!looksLikeJsonObject(parsed)) {
                throw new Error('JSON 객체여야 합니다.');
            }
            extraHeaders = parsed;
        } catch (error) {
            toast(`추가 헤더 JSON이 올바르지 않습니다: ${error.message}`, 'error');
            els.headers.focus();
            return;
        }
    }

    setSending(true);
    try {
        const result = await sendRequest({
            method,
            path,
            auth: authMode,
            mastercode: state.masterCode,
            token: state.bearerToken,
            headers: extraHeaders,
            body,
        });
        renderResponse(result, authMode);
    } catch (error) {
        const message = error?.message || String(error);
        toast(message, 'warning');
        if (authMode === 'mastercode' && !state.masterCode) {
            document.dispatchEvent(new CustomEvent('console:focus-mastercode'));
        } else if (authMode === 'bearer' && !state.bearerToken) {
            els.bearerInput.focus();
        }
    } finally {
        setSending(false);
    }
}

function resetRequest() {
    els.presetSelect.value = PRESETS[0].id;
    els.headers.value = '{}';
    applyPreset(PRESETS[0].id);
    resetResponse();
    toast('요청 빌더를 초기화했습니다.', 'info', 1800);
}

function resetResponse() {
    lastResponse = null;
    lastResponseBodyText = '';
    els.responseEmpty.hidden = false;
    els.responseContent.hidden = true;
    els.responseDesc.textContent = '요청을 보내면 결과가 여기에 표시됩니다.';
    els.copyResponse.hidden = true;
    selectResponseTab('body');
}

function selectResponseTab(tabName) {
    els.responseTabs.forEach((tab) => {
        const active = tab.dataset.responseTab === tabName;
        tab.classList.toggle('is-active', active);
        tab.setAttribute('aria-selected', String(active));
    });
    const showHeaders = tabName === 'headers';
    els.responseBodyPane.hidden = showHeaders;
    els.responseHeadersPane.hidden = !showHeaders;
}

function statusTone(status) {
    if (status >= 200 && status < 300) return 'is-success';
    if (status === 401 || status === 403 || status >= 500) return 'is-error';
    if (status >= 400) return 'is-warning';
    if (status >= 300) return 'is-info';
    return 'is-info';
}

function renderResponse(result, authMode) {
    lastResponse = result;
    els.responseEmpty.hidden = true;
    els.responseContent.hidden = false;
    els.copyResponse.hidden = false;

    let bodyText;
    let headersText;
    let hintText = '';
    let hintClass = '';

    if (result.networkError) {
        els.responseDesc.textContent = '요청을 보내지 못했습니다.';
        els.responseStatus.className = 'status-pill is-error';
        els.responseStatus.textContent = 'NETWORK ERROR';
        els.responseDuration.textContent = `${result.durationMs ?? 0} ms`;
        els.responseSize.textContent = '';
        els.responseUrl.textContent = `${result.method} ${result.requestUrl}`;
        bodyText = `요청 실패: ${result.error}`;
        headersText = '(응답 헤더 없음)';
        hintText = '서버에 연결하지 못했습니다. 네트워크 상태와 요청 URL을 확인해 주세요.';
    } else {
        els.responseDesc.textContent = `${result.method} 요청에 대한 응답입니다.`;
        els.responseStatus.className = `status-pill ${statusTone(result.status)}`;
        els.responseStatus.textContent = `${result.status} ${result.statusText}`.trim();
        els.responseDuration.textContent = `${result.durationMs} ms`;
        els.responseSize.textContent = formatBytes(result.bytes);
        els.responseUrl.textContent = `${result.method} ${result.url}`;

        if (result.json !== null) {
            bodyText = prettyJson(result.json);
        } else if (result.raw) {
            bodyText = result.raw;
            if (result.contentType.includes('text/html')) {
                bodyText = `[HTML 응답]\n${result.raw}`;
            }
        } else {
            bodyText = '(응답 본문 없음)';
        }

        const headerEntries = Object.entries(result.headers || {});
        headersText = headerEntries.length
            ? headerEntries.map(([key, value]) => `${key}: ${value}`).join('\n')
            : '(응답 헤더 없음)';

        if (isAuthFailure(result)) {
            hintText = authFailureHint(result, authMode);
            hintClass = 'is-error';
        } else if (result.status >= 500) {
            hintText = '서버에서 오류가 발생했습니다. 요청 본문과 인증 정보를 확인해 주세요.';
            hintClass = 'is-error';
        } else if (result.redirected) {
            hintText = '요청이 리다이렉트되었습니다. 최종 요청 URL을 확인해 주세요.';
            hintClass = 'is-info';
        }
    }

    if (hintText) {
        els.responseHint.textContent = hintText;
        els.responseHint.className = `response-hint${hintClass === 'is-info' ? ' is-info' : ''}`;
        els.responseHint.hidden = false;
    } else {
        els.responseHint.hidden = true;
        els.responseHint.textContent = '';
    }

    lastResponseBodyText = bodyText;
    els.responseBodyPane.textContent = bodyText;
    els.responseHeadersPane.textContent = headersText;
    selectResponseTab('body');
}
