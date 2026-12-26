import { sendRequest, describeFailure, isAuthFailure } from './api.js';
import { state } from './state.js';
import { toast, openModal, closeModal, confirmDialog } from './ui.js';
import {
    escapeHtml,
    copyText,
    parseLines,
    splitTokens,
    prettyJson,
    looksLikeJsonObject,
    uniqueSorted,
    COPY_ICON,
} from './util.js';

const AUTH_METHOD_OPTIONS = ['client_secret_basic', 'client_secret_post', 'none'];
const GRANT_TYPE_OPTIONS = ['authorization_code', 'refresh_token', 'client_credentials'];
const DEFAULT_SCOPES = ['openid', 'profile', 'email'];
const DEFAULT_AUTH_METHODS = ['client_secret_basic', 'client_secret_post'];
const DEFAULT_GRANT_TYPES = ['authorization_code', 'refresh_token'];
const SCOPE_SUGGESTIONS = ['openid', 'profile', 'email', 'offline_access'];

let els = {};
let clients = [];
let onUseClient = null;
let loadSequence = 0;
let loading = false;
let loadedOnce = false;
let errorState = null;
let searchQuery = '';

export function initClients(options = {}) {
    onUseClient = options.onUseClient || null;
    els = {
        list: document.getElementById('client-list'),
        count: document.getElementById('clients-count'),
        notice: document.getElementById('clients-notice'),
        search: document.getElementById('client-search'),
        refresh: document.getElementById('clients-refresh'),
        create: document.getElementById('client-new'),
    };

    els.refresh.addEventListener('click', () => {
        if (!state.masterCode) {
            toast('마스터코드를 먼저 입력해 주세요.', 'warning');
            focusMasterCode();
            return;
        }
        loadClients({ announce: true });
    });
    els.create.addEventListener('click', () => {
        if (!state.masterCode) {
            toast('클라이언트를 등록하려면 마스터코드를 먼저 입력해 주세요.', 'warning');
            focusMasterCode();
            return;
        }
        openClientForm(null);
    });
    els.search.addEventListener('input', () => {
        searchQuery = els.search.value.trim().toLowerCase();
        render();
    });
    els.notice.addEventListener('click', (event) => {
        const button = event.target.closest('button');
        if (!button) return;
        if (button.dataset.retry !== undefined) {
            loadClients({ announce: true });
        } else if (button.dataset.focusMastercode !== undefined) {
            focusMasterCode();
        }
    });
    els.list.addEventListener('click', handleListClick);

    render();
    return { refresh: loadClients, reset };
}

export function reset() {
    loadSequence += 1;
    clients = [];
    loading = false;
    loadedOnce = false;
    errorState = null;
    render();
}

export async function loadClients({ announce = false } = {}) {
    if (!state.masterCode) {
        reset();
        return;
    }

    const sequence = ++loadSequence;
    loading = true;
    errorState = null;
    render();

    try {
        const result = await sendRequest({
            method: 'GET',
            path: '/api/mgnt/oauth/clients',
            auth: 'mastercode',
            mastercode: state.masterCode,
        });
        if (sequence !== loadSequence) return;

        if (result.ok && Array.isArray(result.json)) {
            clients = result.json;
            loadedOnce = true;
            errorState = null;
            document.dispatchEvent(new CustomEvent('clients:loaded', { detail: clients }));
            if (announce) {
                toast(`${clients.length}개의 클라이언트를 불러왔습니다.`, 'success');
            }
        } else if (result.ok) {
            errorState = {
                message: '예상하지 못한 응답 형식입니다.',
                hint: '클라이언트 목록 API가 배열을 반환하지 않았습니다.',
            };
        } else {
            const base = describeFailure(result);
            const authFailed = isAuthFailure(result);
            errorState = {
                message: base,
                hint: authFailed
                    ? '마스터코드가 올바른지, 만료되지 않았는지 확인해 주세요.'
                    : '',
            };
            if (announce) {
                toast(base, 'error');
            }
        }
    } catch (error) {
        if (sequence !== loadSequence) return;
        errorState = {
            message: error?.message || String(error),
            hint: '',
        };
        if (announce) {
            toast(error?.message || String(error), 'error');
        }
    } finally {
        if (sequence === loadSequence) {
            loading = false;
            render();
        }
    }
}

function render() {
    renderNotice();
    renderCount();
    renderList();
}

function renderCount() {
    if (!state.masterCode) {
        els.count.textContent = '';
        return;
    }
    const visible = getFilteredClients().length;
    els.count.textContent = visible === clients.length
        ? `${clients.length}개`
        : `${visible} / ${clients.length}개`;
}

function renderNotice() {
    if (!errorState) {
        els.notice.hidden = true;
        els.notice.className = 'notice';
        els.notice.innerHTML = '';
        return;
    }
    els.notice.hidden = false;
    els.notice.className = 'notice is-error';
    els.notice.innerHTML = `
        <div>
            <strong>요청에 실패했습니다.</strong>
            ${escapeHtml(errorState.message)}
            ${errorState.hint ? `<div>${escapeHtml(errorState.hint)}</div>` : ''}
        </div>
        <div class="notice-actions">
            <button type="button" class="btn btn-ghost btn-sm" data-retry>다시 시도</button>
        </div>`;
}

function getFilteredClients() {
    if (!searchQuery) return clients;
    return clients.filter((client) => {
        const haystack = [
            client.name,
            client.id,
            client.ams_refer,
            ...(client.scopes || []),
            ...(client.redirect_uris || []),
            ...(client.post_logout_redirect_uris || []),
            ...(client.authentication_methods || []),
            ...(client.authorization_grant_types || []),
            ...(client.allowed_roles || []),
        ];
        return haystack.some((value) => String(value ?? '').toLowerCase().includes(searchQuery));
    });
}

function renderList() {
    if (!state.masterCode) {
        els.list.innerHTML = emptyState({
            icon: 'shield',
            title: '마스터코드를 입력해 주세요',
            description: 'OAuth 클라이언트 관리 API는 사이드바의 Master Code 인증이 필요합니다.',
            action: '<button type="button" class="btn btn-outline" data-action="focus-mastercode">마스터코드 입력</button>',
        });
        return;
    }

    if (loading && clients.length === 0) {
        els.list.innerHTML = '<div class="is-loading"><span class="loader"></span>클라이언트를 불러오는 중...</div>';
        return;
    }

    if (!loading && errorState && clients.length === 0) {
        els.list.innerHTML = emptyState({
            icon: 'alert',
            title: '클라이언트 목록을 불러오지 못했습니다',
            description: errorState.hint || '마스터코드를 확인한 뒤 다시 시도해 주세요.',
            action: '<button type="button" class="btn btn-outline" data-action="retry">다시 시도</button>',
        });
        return;
    }

    const visible = getFilteredClients();
    if (visible.length === 0) {
        if (clients.length === 0) {
            els.list.innerHTML = emptyState({
                icon: 'plus',
                title: '아직 등록된 클라이언트가 없습니다',
                description: '첫 OAuth 클라이언트를 등록해 An Account 로그인을 연동해 보세요.',
                action: '<button type="button" class="btn btn-primary" data-action="new">+ 새 클라이언트</button>',
            });
        } else {
            els.list.innerHTML = emptyState({
                icon: 'search',
                title: '검색 결과가 없습니다',
                description: '다른 검색어를 입력해 보세요.',
                action: '',
            });
        }
        return;
    }

    els.list.innerHTML = visible.map(renderClientCard).join('');
}

function emptyState({ icon, title, description, action }) {
    const icons = {
        shield: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3 4 7v5c0 5 3.4 8.3 8 9 4.6-.7 8-4 8-9V7l-8-4Z"/><path d="M12 8v4M12 15.5v.5"/></svg>',
        alert: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3 2.8 19h18.4L12 3Z"/><path d="M12 9v4.5M12 16.2v.3"/></svg>',
        plus: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3.5" y="3.5" width="17" height="17" rx="4"/><path d="M12 8v8M8 12h8"/></svg>',
        search: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg>',
    };
    return `
        <div class="empty-state">
            ${icons[icon] || icons.shield}
            <p><strong>${escapeHtml(title)}</strong></p>
            <p class="empty-sub">${escapeHtml(description)}</p>
            ${action || ''}
        </div>`;
}

function renderClientCard(client) {
    const scopes = uniqueSorted(client.scopes);
    const grants = uniqueSorted(client.authorization_grant_types);
    const methods = uniqueSorted(client.authentication_methods);
    const redirects = uniqueSorted(client.redirect_uris);
    const logoutRedirects = uniqueSorted(client.post_logout_redirect_uris);
    const roles = uniqueSorted(client.allowed_roles);
    const name = escapeHtml(client.name || '(이름 없음)');
    const id = escapeHtml(client.id);

    const chipRow = (items, variant = '') => {
        if (!items.length) return '<span class="chip-empty">없음</span>';
        return `<div class="chip-row">${items.map((item) => `<span class="chip ${variant}">${escapeHtml(item)}</span>`).join('')}</div>`;
    };
    const uriList = (items) => {
        if (!items.length) return '<span class="chip-empty">없음</span>';
        const shown = items.slice(0, 2).map((uri) => `<li>${escapeHtml(uri)}</li>`).join('');
        const more = items.length > 2 ? `<li class="uri-more">외 ${items.length - 2}개</li>` : '';
        return `<ul class="uri-list">${shown}${more}</ul>`;
    };

    return `
        <article class="client-card" data-id="${id}">
            <div class="client-card-head">
                <div class="client-title-wrap">
                    <div class="client-name-line">
                        <h3 class="client-name">${name}</h3>
                        ${client.ams_refer ? `<span class="chip is-warm">AMS · ${escapeHtml(client.ams_refer)}</span>` : ''}
                    </div>
                    <div class="client-id-row">
                        <span class="client-id" title="${id}">${id}</span>
                        <button type="button" class="copy-btn" data-action="copy" data-copy="${id}"
                                aria-label="Client ID 복사" title="Client ID 복사">${COPY_ICON}</button>
                    </div>
                </div>
                <div class="client-actions">
                    <button type="button" class="btn btn-ghost btn-sm" data-action="token">토큰 발급</button>
                    <button type="button" class="btn btn-ghost btn-sm" data-action="edit">편집</button>
                    <button type="button" class="btn btn-ghost btn-sm" data-action="rotate">Secret 재발급</button>
                    <button type="button" class="btn btn-danger btn-sm" data-action="delete">삭제</button>
                </div>
            </div>
            <div class="client-meta-grid">
                <div class="meta-block">
                    <span class="meta-label">Scopes</span>
                    ${chipRow(scopes)}
                </div>
                <div class="meta-block">
                    <span class="meta-label">Grant Types</span>
                    ${chipRow(grants)}
                </div>
                <div class="meta-block">
                    <span class="meta-label">Auth Methods</span>
                    ${chipRow(methods, 'is-muted')}
                </div>
                <div class="meta-block">
                    <span class="meta-label">Allowed Roles</span>
                    ${roles.length ? chipRow(roles, 'is-green') : '<span class="chip-empty">제한 없음</span>'}
                </div>
                <div class="meta-block span-2">
                    <span class="meta-label">Redirect URIs</span>
                    ${uriList(redirects)}
                </div>
                ${logoutRedirects.length ? `
                <div class="meta-block span-2">
                    <span class="meta-label">Post Logout Redirect URIs</span>
                    ${uriList(logoutRedirects)}
                </div>` : ''}
            </div>
        </article>`;
}

async function handleListClick(event) {
    const button = event.target.closest('button');
    if (!button) return;
    const action = button.dataset.action;

    if (action === 'focus-mastercode') {
        focusMasterCode();
        return;
    }
    if (action === 'retry') {
        loadClients({ announce: true });
        return;
    }
    if (action === 'new') {
        if (!state.masterCode) {
            focusMasterCode();
            return;
        }
        openClientForm(null);
        return;
    }
    if (action === 'copy') {
        if (await copyText(button.dataset.copy || '')) {
            button.classList.add('is-copied');
            toast('Client ID를 복사했습니다.', 'success', 1800);
            window.setTimeout(() => button.classList.remove('is-copied'), 1200);
        } else {
            toast('클립보드에 복사하지 못했습니다.', 'error');
        }
        return;
    }

    const card = button.closest('.client-card');
    if (!card) return;
    const client = clients.find((item) => item.id === card.dataset.id);
    if (!client) return;

    switch (action) {
        case 'edit':
            openClientForm(client);
            break;
        case 'rotate':
            await rotateSecret(client);
            break;
        case 'delete':
            await deleteClient(client);
            break;
        case 'token':
            onUseClient?.(client);
            break;
        default:
            break;
    }
}

async function rotateSecret(client) {
    const confirmed = await confirmDialog({
        title: 'Client Secret 재발급',
        message: `"${client.name}" 클라이언트의 Secret을 재발급할까요?\n기존 Secret은 즉시 사용할 수 없게 됩니다.`,
        confirmLabel: '재발급',
        danger: true,
    });
    if (!confirmed) return;

    try {
        const result = await sendRequest({
            method: 'POST',
            path: `/api/mgnt/oauth/clients/${encodeURIComponent(client.id)}/rotate-secret`,
            auth: 'mastercode',
            mastercode: state.masterCode,
        });
        if (result.ok && result.json) {
            showSecretModal({
                title: 'Client Secret 재발급 완료',
                subtitle: `"${client.name}" 클라이언트의 새 Secret입니다.`,
                client: result.json,
            });
            await loadClients();
        } else {
            reportFailure(result);
        }
    } catch (error) {
        toast(error?.message || String(error), 'error');
    }
}

async function deleteClient(client) {
    const confirmed = await confirmDialog({
        title: '클라이언트 삭제',
        message: `"${client.name}" 클라이언트를 삭제할까요?\n이 작업은 되돌릴 수 없습니다.`,
        confirmLabel: '삭제',
        danger: true,
    });
    if (!confirmed) return;

    try {
        const result = await sendRequest({
            method: 'DELETE',
            path: `/api/mgnt/oauth/clients/${encodeURIComponent(client.id)}`,
            auth: 'mastercode',
            mastercode: state.masterCode,
        });
        if (result.ok) {
            toast(`"${client.name}" 클라이언트를 삭제했습니다.`, 'success');
            await loadClients();
        } else {
            reportFailure(result);
        }
    } catch (error) {
        toast(error?.message || String(error), 'error');
    }
}

function reportFailure(result) {
    let message = describeFailure(result);
    if (isAuthFailure(result)) {
        message += ' 마스터코드를 확인해 주세요.';
    }
    toast(message, 'error', 5000);
}

function showSecretModal({ title, subtitle, client }) {
    openModal({
        title,
        size: 'md',
        bodyHtml: `
            <div class="secret-modal">
                <p class="field-hint">${escapeHtml(subtitle)}</p>
                <div class="form-warning">
                    Client Secret은 지금 화면에서만 확인할 수 있습니다.
                    안전한 곳에 보관하고, 유출되었다면 즉시 재발급하세요.
                </div>
                <div class="secret-block">
                    <span class="secret-label">Client ID</span>
                    <div class="secret-value-row">
                        <span class="secret-value">${escapeHtml(client.id)}</span>
                        <button type="button" class="btn btn-ghost btn-sm" data-copy-value="${escapeHtml(client.id)}">복사</button>
                    </div>
                </div>
                <div class="secret-block is-secret">
                    <span class="secret-label">Client Secret</span>
                    <div class="secret-value-row">
                        <span class="secret-value">${escapeHtml(client.secret || '')}</span>
                        <button type="button" class="btn btn-ghost btn-sm" data-copy-value="${escapeHtml(client.secret || '')}">복사</button>
                    </div>
                </div>
            </div>`,
        footerHtml: '<button type="button" class="btn btn-primary" data-modal-close>확인</button>',
        onMount(modalEl) {
            modalEl.querySelectorAll('[data-copy-value]').forEach((button) => {
                button.addEventListener('click', async () => {
                    if (await copyText(button.dataset.copyValue || '')) {
                        toast('클립보드에 복사했습니다.', 'success', 1800);
                    } else {
                        toast('클립보드에 복사하지 못했습니다.', 'error');
                    }
                });
            });
        },
    });
}

function focusMasterCode() {
    document.dispatchEvent(new CustomEvent('console:focus-mastercode'));
}

/* ============================================================
   Client create / edit form
   ============================================================ */

function dedupeTokens(values) {
    const seen = new Set();
    const result = [];
    for (const raw of values || []) {
        const value = String(raw ?? '').trim();
        if (value && !seen.has(value)) {
            seen.add(value);
            result.push(value);
        }
    }
    return result;
}

function checkPills(name, options, selected) {
    const set = new Set(selected || []);
    return options.map((option) => `
        <label class="check-pill">
            <input type="checkbox" name="${escapeHtml(name)}" value="${escapeHtml(option)}" ${set.has(option) ? 'checked' : ''}>
            <span>${escapeHtml(option)}</span>
        </label>`).join('');
}

function createTokenEditor(root, initialTokens) {
    const listEl = root.querySelector('[data-token-list]');
    const inputEl = root.querySelector('[data-token-input]');
    const addButton = root.querySelector('[data-token-add]');
    let tokens = dedupeTokens(initialTokens);

    const render = () => {
        if (tokens.length === 0) {
            listEl.innerHTML = '<span class="token-empty">추가된 항목이 없습니다.</span>';
        } else {
            listEl.innerHTML = tokens.map((token, index) => `
                <span class="token">
                    ${escapeHtml(token)}
                    <button type="button" data-remove-index="${index}" aria-label="${escapeHtml(token)} 제거">×</button>
                </span>`).join('');
        }
        root.querySelectorAll('[data-suggestion]').forEach((button) => {
            button.classList.toggle('is-active', tokens.includes(button.dataset.suggestion));
        });
    };

    const addTokens = (text) => {
        const newTokens = dedupeTokens(splitTokens(text));
        if (newTokens.length === 0) return false;
        let added = false;
        for (const token of newTokens) {
            if (!tokens.includes(token)) {
                tokens.push(token);
                added = true;
            }
        }
        render();
        return added;
    };

    listEl.addEventListener('click', (event) => {
        const button = event.target.closest('[data-remove-index]');
        if (!button) return;
        const index = Number(button.dataset.removeIndex);
        if (Number.isInteger(index) && index >= 0 && index < tokens.length) {
            tokens.splice(index, 1);
            render();
        }
    });

    addButton.addEventListener('click', () => {
        addTokens(inputEl.value);
        inputEl.value = '';
        inputEl.focus();
    });

    inputEl.addEventListener('keydown', (event) => {
        if (event.key === 'Enter' || event.key === ',') {
            event.preventDefault();
            addTokens(inputEl.value);
            inputEl.value = '';
        } else if (event.key === 'Backspace' && inputEl.value === '' && tokens.length > 0) {
            tokens.pop();
            render();
        }
    });

    root.querySelectorAll('[data-suggestion]').forEach((button) => {
        button.addEventListener('click', () => {
            const suggestion = button.dataset.suggestion;
            const index = tokens.indexOf(suggestion);
            if (index >= 0) {
                tokens.splice(index, 1);
            } else {
                tokens.push(suggestion);
            }
            render();
        });
    });

    render();
    return {
        getValue: () => [...tokens],
        commitPending: () => {
            if (inputEl.value.trim()) {
                addTokens(inputEl.value);
                inputEl.value = '';
            }
        },
    };
}

function openClientForm(existing) {
    const isEdit = Boolean(existing);
    const initialScopes = isEdit ? (existing.scopes || []) : DEFAULT_SCOPES;
    const initialMethods = isEdit ? (existing.authentication_methods || []) : DEFAULT_AUTH_METHODS;
    const initialGrants = isEdit ? (existing.authorization_grant_types || []) : DEFAULT_GRANT_TYPES;
    const authMethodOptions = dedupeTokens([...AUTH_METHOD_OPTIONS, ...initialMethods]);
    const grantTypeOptions = dedupeTokens([...GRANT_TYPE_OPTIONS, ...initialGrants]);
    const clientSettingsText = prettyJson(
        isEdit && looksLikeJsonObject(existing.client_settings) ? existing.client_settings : {},
    );
    const tokenSettingsText = prettyJson(
        isEdit && looksLikeJsonObject(existing.token_settings) ? existing.token_settings : {},
    );
    const redirectUrisText = isEdit ? uniqueSorted(existing.redirect_uris).join('\n') : '';
    const postLogoutText = isEdit ? uniqueSorted(existing.post_logout_redirect_uris).join('\n') : '';
    const rolesText = isEdit ? uniqueSorted(existing.allowed_roles).join(', ') : '';

    const bodyHtml = `
        <form id="client-form" class="client-form" novalidate>
            <div class="form-grid two">
                <div class="field span-2">
                    <label for="cf-name">클라이언트 이름 <span class="required">*</span></label>
                    <input class="input" id="cf-name" name="name" maxlength="200" required
                           autocomplete="off" placeholder="예: An Apply"
                           value="${escapeHtml(isEdit ? existing.name : '')}">
                </div>
                <div class="field span-2">
                    <label for="cf-ams-refer">AMS Refer <span class="label-note">(선택)</span></label>
                    <input class="input mono" id="cf-ams-refer" name="ams_refer" autocomplete="off"
                           spellcheck="false" placeholder="예: assignment"
                           value="${escapeHtml(isEdit ? (existing.ams_refer || '') : '')}">
                    <p class="field-hint">AMS 연동 시 referrer 식별자로 사용됩니다.</p>
                </div>
                <div class="field span-2" data-scope-field>
                    <label>Scopes</label>
                    <div class="token-list" data-token-list></div>
                    <div class="token-input-row">
                        <input class="input mono" data-token-input autocomplete="off" spellcheck="false"
                               placeholder="scope 입력 후 Enter (예: permission:owner:announcement)">
                        <button type="button" class="btn btn-outline btn-sm" data-token-add>추가</button>
                    </div>
                    <div class="suggestions">
                        <span class="suggestion-label">자주 쓰는 scope</span>
                        ${SCOPE_SUGGESTIONS.map((scope) => `
                            <button type="button" class="suggestion-chip" data-suggestion="${scope}">${scope}</button>`).join('')}
                    </div>
                    <p class="field-hint">커스텀 scope는 <code>permission:owner:{namespace}</code> 형식으로 추가할 수 있습니다.</p>
                </div>
                <div class="field span-2">
                    <label for="cf-redirect">Redirect URIs <span class="label-note">(한 줄에 하나씩)</span></label>
                    <textarea class="input mono code-area" id="cf-redirect" rows="3" spellcheck="false"
                              placeholder="https://app.example.com/login/oauth2/code/anaccount">${escapeHtml(redirectUrisText)}</textarea>
                </div>
                <div class="field span-2">
                    <label for="cf-post-logout">Post Logout Redirect URIs <span class="label-note">(한 줄에 하나씩)</span></label>
                    <textarea class="input mono code-area" id="cf-post-logout" rows="2" spellcheck="false"
                              placeholder="https://app.example.com">${escapeHtml(postLogoutText)}</textarea>
                </div>
                <div class="field">
                    <label>Authentication Methods</label>
                    <div class="check-pills" data-check-group="auth-methods">
                        ${checkPills('authentication_methods', authMethodOptions, initialMethods)}
                    </div>
                </div>
                <div class="field">
                    <label>Authorization Grant Types</label>
                    <div class="check-pills" data-check-group="grant-types">
                        ${checkPills('authorization_grant_types', grantTypeOptions, initialGrants)}
                    </div>
                </div>
                <div class="field span-2">
                    <label for="cf-roles">Allowed Roles <span class="label-note">(쉼표로 구분, 선택)</span></label>
                    <input class="input mono" id="cf-roles" autocomplete="off" spellcheck="false"
                           placeholder="ROLE_ADMIN, ROLE_USER" value="${escapeHtml(rolesText)}">
                </div>
            </div>
            <details class="advanced">
                <summary>고급 설정 (client_settings / token_settings)</summary>
                <div class="advanced-body">
                    <div class="form-grid two">
                        <div class="field">
                            <label for="cf-client-settings">client_settings (JSON)</label>
                            <textarea class="input mono code-area" id="cf-client-settings" rows="5" spellcheck="false">${escapeHtml(clientSettingsText)}</textarea>
                            <p class="field-hint">예: <code>{"settings.client.require-proof-key": true}</code></p>
                        </div>
                        <div class="field">
                            <label for="cf-token-settings">token_settings (JSON)</label>
                            <textarea class="input mono code-area" id="cf-token-settings" rows="5" spellcheck="false">${escapeHtml(tokenSettingsText)}</textarea>
                            <p class="field-hint">예: <code>{"settings.token.access-token-time-to-live": "PT1H"}</code></p>
                        </div>
                    </div>
                </div>
            </details>
            <div class="form-error" id="client-form-error" role="alert" hidden></div>
        </form>`;

    const footerHtml = `
        <button type="button" class="btn btn-ghost" data-modal-close>취소</button>
        <button type="submit" form="client-form" class="btn btn-primary" id="client-submit-btn">
            ${isEdit ? '저장' : '생성'}
        </button>`;

    openModal({
        title: isEdit ? `클라이언트 편집` : '새 OAuth 클라이언트',
        size: 'md',
        bodyHtml,
        footerHtml,
        onMount(modalEl) {
            const form = modalEl.querySelector('#client-form');
            const scopeEditor = createTokenEditor(modalEl.querySelector('[data-scope-field]'), initialScopes);
            const nameInput = modalEl.querySelector('#cf-name');
            const amsReferInput = modalEl.querySelector('#cf-ams-refer');
            const redirectInput = modalEl.querySelector('#cf-redirect');
            const postLogoutInput = modalEl.querySelector('#cf-post-logout');
            const rolesInput = modalEl.querySelector('#cf-roles');
            const clientSettingsInput = modalEl.querySelector('#cf-client-settings');
            const tokenSettingsInput = modalEl.querySelector('#cf-token-settings');
            const errorEl = modalEl.querySelector('#client-form-error');
            const submitButton = modalEl.querySelector('#client-submit-btn');
            let submitting = false;

            const showError = (message) => {
                errorEl.textContent = message;
                errorEl.hidden = false;
                errorEl.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
            };
            const hideError = () => {
                errorEl.hidden = true;
                errorEl.textContent = '';
            };
            const setSubmitting = (value) => {
                submitting = value;
                submitButton.disabled = value;
                submitButton.textContent = value
                    ? (isEdit ? '저장 중...' : '생성 중...')
                    : (isEdit ? '저장' : '생성');
            };

            form.addEventListener('submit', async (event) => {
                event.preventDefault();
                if (submitting) return;
                hideError();

                scopeEditor.commitPending();
                const name = nameInput.value.trim();
                if (!name) {
                    showError('클라이언트 이름을 입력해 주세요.');
                    nameInput.focus();
                    return;
                }

                let clientSettings;
                let tokenSettings;
                try {
                    clientSettings = parseSettingsJson(clientSettingsInput.value, 'client_settings');
                } catch (error) {
                    showError(error.message);
                    clientSettingsInput.focus();
                    return;
                }
                try {
                    tokenSettings = parseSettingsJson(tokenSettingsInput.value, 'token_settings');
                } catch (error) {
                    showError(error.message);
                    tokenSettingsInput.focus();
                    return;
                }

                const checkedValues = (name) => [...form.querySelectorAll(`input[name="${name}"]:checked`)]
                    .map((input) => input.value);
                const authenticationMethods = checkedValues('authentication_methods');
                const authorizationGrantTypes = checkedValues('authorization_grant_types');
                if (authenticationMethods.length === 0) {
                    showError('Authentication Method를 하나 이상 선택해 주세요.');
                    return;
                }
                if (authorizationGrantTypes.length === 0) {
                    showError('Authorization Grant Type을 하나 이상 선택해 주세요.');
                    return;
                }

                const payload = {
                    name,
                    scopes: scopeEditor.getValue(),
                    redirect_uris: parseLines(redirectInput.value),
                    post_logout_redirect_uris: parseLines(postLogoutInput.value),
                    authentication_methods: authenticationMethods,
                    authorization_grant_types: authorizationGrantTypes,
                    allowed_roles: dedupeTokens(splitTokens(rolesInput.value)),
                    ams_refer: amsReferInput.value.trim() || null,
                    client_settings: clientSettings,
                    token_settings: tokenSettings,
                };

                setSubmitting(true);
                try {
                    const result = await sendRequest({
                        method: isEdit ? 'PUT' : 'POST',
                        path: isEdit
                            ? `/api/mgnt/oauth/clients/${encodeURIComponent(existing.id)}`
                            : '/api/mgnt/oauth/clients',
                        auth: 'mastercode',
                        mastercode: state.masterCode,
                        body: payload,
                    });

                    if (!result.ok) {
                        let message = describeFailure(result);
                        if (isAuthFailure(result)) {
                            message += '\n마스터코드가 만료되었거나 올바르지 않을 수 있습니다.';
                        }
                        showError(message);
                        return;
                    }

                    const saved = result.json;
                    closeModal();
                    toast(isEdit ? '클라이언트를 수정했습니다.' : '클라이언트를 생성했습니다.', 'success');
                    if (!isEdit && saved) {
                        showSecretModal({
                            title: '클라이언트가 생성되었습니다',
                            subtitle: `"${saved.name || name}" 클라이언트가 등록되었습니다.`,
                            client: saved,
                        });
                    }
                    await loadClients();
                } catch (error) {
                    showError(error?.message || String(error));
                } finally {
                    setSubmitting(false);
                }
            });
        },
    });
}

function parseSettingsJson(text, label) {
    const trimmed = String(text || '').trim();
    if (!trimmed) return {};
    let parsed;
    try {
        parsed = JSON.parse(trimmed);
    } catch (error) {
        throw new Error(`${label} JSON이 올바르지 않습니다: ${error.message}`);
    }
    if (!looksLikeJsonObject(parsed)) {
        throw new Error(`${label}은(는) JSON 객체여야 합니다.`);
    }
    return parsed;
}
