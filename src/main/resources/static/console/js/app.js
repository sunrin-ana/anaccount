import { sendRequest, describeFailure } from './api.js';
import { state, setMasterCode } from './state.js';
import { initClients } from './clients.js';
import { initExplorer } from './explorer.js';
import { toast } from './ui.js';
import { escapeHtml } from './util.js';

const VIEW_TITLES = {
    clients: 'OAuth 클라이언트',
    explorer: 'API 호출',
};

const sidebar = document.getElementById('sidebar');
const sidebarScrim = document.getElementById('sidebar-scrim');
const menuToggle = document.getElementById('menu-toggle');
const masterInput = document.getElementById('mastercode-input');
const masterToggle = document.getElementById('mastercode-toggle');
const masterClear = document.getElementById('mastercode-clear');
const masterStatus = document.getElementById('mastercode-status');
const masterStatusText = document.getElementById('mastercode-status-text');
const sessionCardEl = document.getElementById('session-card');

let explorerApi = null;
const clientsApi = initClients({
    onUseClient(client) {
        if (!explorerApi) return;
        explorerApi.prefillClient(client.id);
        setView('explorer');
        toast('클라이언트 ID가 토큰 발급 폼에 입력되었습니다. Client Secret을 입력해 주세요.', 'info', 3200);
    },
});
explorerApi = initExplorer();

/* ============================================================
   Mobile sidebar
   ============================================================ */
function openSidebar() {
    sidebar.classList.add('is-open');
    sidebarScrim.classList.add('is-open');
}

function closeSidebar() {
    sidebar.classList.remove('is-open');
    sidebarScrim.classList.remove('is-open');
}

menuToggle.addEventListener('click', () => {
    if (sidebar.classList.contains('is-open')) {
        closeSidebar();
    } else {
        openSidebar();
    }
});
sidebarScrim.addEventListener('click', closeSidebar);

/* ============================================================
   Views (hash routing)
   ============================================================ */
function setView(name, { updateHash = true } = {}) {
    const view = VIEW_TITLES[name] ? name : 'clients';
    document.querySelectorAll('.nav-item').forEach((button) => {
        button.classList.toggle('is-active', button.dataset.view === view);
    });
    document.querySelectorAll('.view').forEach((section) => {
        const active = section.id === `view-${view}`;
        section.classList.toggle('is-active', active);
        section.hidden = !active;
    });
    document.getElementById('topbar-title').textContent = VIEW_TITLES[view];
    if (updateHash && window.location.hash !== `#${view}`) {
        history.replaceState(null, '', `#${view}`);
    }
    closeSidebar();
}

document.querySelectorAll('.nav-item').forEach((button) => {
    button.addEventListener('click', () => setView(button.dataset.view));
});
window.addEventListener('hashchange', () => {
    const name = window.location.hash.replace(/^#/, '');
    setView(name, { updateHash: false });
});
setView(window.location.hash.replace(/^#/, '') || 'clients', { updateHash: false });

/* ============================================================
   Master code
   ============================================================ */
masterInput.value = state.masterCode;

function updateMasterCodeUi() {
    const length = masterInput.value.length;
    masterClear.hidden = length === 0;
    if (length === 0) {
        masterStatus.className = 'mastercode-status is-empty';
        masterStatusText.textContent = '코드 없음';
    } else if (length < 18) {
        masterStatus.className = 'mastercode-status is-empty';
        masterStatusText.textContent = `${length}/18자리 입력 중`;
    } else {
        masterStatus.className = 'mastercode-status is-ready';
        masterStatusText.textContent = '18자리 입력됨';
    }
}

updateMasterCodeUi();

let masterRefreshTimer = null;

masterInput.addEventListener('input', () => {
    const normalized = masterInput.value.replace(/\s+/g, '');
    if (normalized !== masterInput.value) {
        masterInput.value = normalized;
    }
    setMasterCode(normalized);
    updateMasterCodeUi();
    explorerApi.onMasterCodeChange();

    window.clearTimeout(masterRefreshTimer);
    if (normalized.length === 18) {
        masterRefreshTimer = window.setTimeout(() => {
            if (state.masterCode.length === 18) {
                clientsApi.refresh({ announce: false });
            }
        }, 300);
    } else if (normalized.length === 0) {
        clientsApi.reset();
    }
});

masterToggle.addEventListener('click', () => {
    const revealing = masterInput.type === 'password';
    masterInput.type = revealing ? 'text' : 'password';
    masterToggle.classList.toggle('is-active', revealing);
    masterToggle.setAttribute('aria-label', revealing ? '마스터코드 숨기기' : '마스터코드 표시');
    masterToggle.title = revealing ? '숨기기' : '표시 전환';
    masterInput.focus();
});

masterClear.addEventListener('click', () => {
    window.clearTimeout(masterRefreshTimer);
    masterInput.value = '';
    setMasterCode('');
    updateMasterCodeUi();
    explorerApi.onMasterCodeChange();
    clientsApi.reset();
    masterInput.focus();
});

document.addEventListener('console:focus-mastercode', () => {
    openSidebar();
    masterInput.focus();
    masterInput.select();
});

/* ============================================================
   Session card
   ============================================================ */
const AVATAR_ICONS = {
    guest: '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" aria-hidden="true"><circle cx="12" cy="8" r="4"/><path d="M5 20c.8-3.5 3.5-5.5 7-5.5s6.2 2 7 5.5"/></svg>',
};

function initialOf(value) {
    const text = String(value || '').trim();
    return text ? text[0].toUpperCase() : '?';
}

function roleLabel(role) {
    return String(role || '').replace(/^ROLE_/, '');
}

function renderSessionLoading() {
    sessionCardEl.innerHTML = '<div class="session-skeleton"></div>';
}

function renderSessionCard(session) {
    if (!session) {
        renderSessionGuest('세션 정보를 불러오지 못했습니다.');
        return;
    }

    if (session.type === 'pending') {
        const label = session.name || session.email || '회원가입 미완료';
        sessionCardEl.innerHTML = `
            <div class="session-row">
                <div class="session-avatar">${escapeHtml(initialOf(label))}</div>
                <div class="session-main">
                    <div class="session-name">가입 미완료</div>
                    <div class="session-sub">${escapeHtml(session.email || 'Google 계정')}</div>
                </div>
            </div>
            <div class="session-actions">
                <a class="btn btn-primary btn-sm" href="/signup">회원가입 계속하기</a>
            </div>`;
        return;
    }

    if (session.authenticated && session.type === 'user') {
        const displayName = session.name || session.handle || '사용자';
        const roles = [...(session.roles || [])];
        const roleChips = roles.length
            ? `<div class="session-roles">${roles.map((role) => `<span class="chip is-muted">${escapeHtml(roleLabel(role))}</span>`).join('')}</div>`
            : '';
        sessionCardEl.innerHTML = `
            <div class="session-row">
                <div class="session-avatar">${escapeHtml(initialOf(displayName))}</div>
                <div class="session-main">
                    <div class="session-name">${escapeHtml(displayName)}</div>
                    <div class="session-sub">${escapeHtml([session.handle ? `@${session.handle}` : '', session.email || ''].filter(Boolean).join(' · '))}</div>
                </div>
            </div>
            ${roleChips}
            <div class="session-actions">
                <button type="button" class="btn btn-ghost btn-sm" data-logout>로그아웃</button>
            </div>`;
        return;
    }

    if (session.authenticated) {
        sessionCardEl.innerHTML = `
            <div class="session-row">
                <div class="session-avatar">${escapeHtml(initialOf(session.handle || session.name))}</div>
                <div class="session-main">
                    <div class="session-name">${escapeHtml(session.name || session.handle || session.type || '인증됨')}</div>
                    <div class="session-sub">${escapeHtml(session.email || session.type || '')}</div>
                </div>
            </div>
            <div class="session-actions">
                <button type="button" class="btn btn-ghost btn-sm" data-logout>로그아웃</button>
            </div>`;
        return;
    }

    renderSessionGuest('Google 계정으로 로그인');
}

function renderSessionGuest(subtitle) {
    sessionCardEl.innerHTML = `
        <div class="session-row">
            <div class="session-avatar is-guest">${AVATAR_ICONS.guest}</div>
            <div class="session-main">
                <div class="session-name">로그인하지 않음</div>
                <div class="session-sub">${escapeHtml(subtitle)}</div>
            </div>
        </div>
        <div class="session-actions">
            <a class="btn btn-outline btn-sm" href="/login">Google로 로그인</a>
        </div>`;
}

async function loadSession() {
    renderSessionLoading();
    try {
        const result = await sendRequest({
            method: 'GET',
            path: '/api/console/session',
            auth: 'session',
        });
        if (result.ok && result.json) {
            renderSessionCard(result.json);
        } else {
            renderSessionCard(null);
        }
    } catch {
        renderSessionCard(null);
    }
}

sessionCardEl.addEventListener('click', async (event) => {
    const button = event.target.closest('[data-logout]');
    if (!button) return;
    button.disabled = true;
    button.textContent = '로그아웃 중...';
    try {
        const result = await sendRequest({
            method: 'POST',
            path: '/api/console/logout',
            auth: 'session',
        });
        if (result.ok) {
            toast('로그아웃했습니다.', 'success');
            await loadSession();
        } else {
            toast(describeFailure(result), 'error');
            button.disabled = false;
            button.textContent = '로그아웃';
        }
    } catch (error) {
        toast(error?.message || String(error), 'error');
        button.disabled = false;
        button.textContent = '로그아웃';
    }
});

/* ============================================================
   Boot
   ============================================================ */
document.getElementById('origin-badge').textContent = window.location.origin;

loadSession();
if (state.masterCode.length === 18) {
    clientsApi.refresh({ announce: false });
}
