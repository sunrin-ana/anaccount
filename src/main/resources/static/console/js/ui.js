import { escapeHtml } from './util.js';

let activeModal = null;

export function openModal({
    title,
    bodyHtml = '',
    footerHtml = '',
    size = 'md',
    dismissible = true,
    onMount,
    onClose,
} = {}) {
    const host = document.getElementById('modal-root');
    host.innerHTML = `
        <div class="modal-backdrop" data-modal-backdrop>
            <div class="modal modal-${escapeHtml(size)}" role="dialog" aria-modal="true"
                 aria-labelledby="modal-title" tabindex="-1">
                <div class="modal-header">
                    <h3 id="modal-title">${escapeHtml(title)}</h3>
                    ${dismissible ? `
                        <button type="button" class="icon-btn" data-modal-close aria-label="닫기" title="닫기">
                            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"
                                 stroke-linecap="round" aria-hidden="true"><path d="M6 6l12 12M18 6 6 18"/></svg>
                        </button>` : ''}
                </div>
                <div class="modal-body">${bodyHtml}</div>
                ${footerHtml ? `<div class="modal-footer">${footerHtml}</div>` : ''}
            </div>
        </div>`;
    host.hidden = false;
    document.body.classList.add('modal-open');

    const backdrop = host.querySelector('[data-modal-backdrop]');
    const modalEl = host.querySelector('.modal');

    const handleKeydown = (event) => {
        if (event.key === 'Escape' && dismissible) {
            closeModal();
        }
    };
    document.addEventListener('keydown', handleKeydown);

    activeModal = {
        onClose,
        cleanup: () => document.removeEventListener('keydown', handleKeydown),
    };

    backdrop.addEventListener('mousedown', (event) => {
        if (event.target === backdrop && dismissible) {
            closeModal();
        }
    });
    host.querySelectorAll('[data-modal-close]').forEach((button) => {
        button.addEventListener('click', () => closeModal());
    });

    if (onMount) {
        onMount(modalEl, closeModal);
    }

    const autofocus = modalEl.querySelector('[autofocus], input:not([type="hidden"]), select, textarea');
    (autofocus || modalEl).focus({ preventScroll: true });

    return { modalEl, close: closeModal };
}

export function closeModal() {
    const host = document.getElementById('modal-root');
    if (!host || host.hidden) return;
    const current = activeModal;
    activeModal = null;
    host.hidden = true;
    host.innerHTML = '';
    document.body.classList.remove('modal-open');
    if (current) {
        current.cleanup?.();
        try {
            current.onClose?.();
        } catch (error) {
            console.error(error);
        }
    }
}

export function confirmDialog({
    title,
    message,
    confirmLabel = '확인',
    cancelLabel = '취소',
    danger = false,
}) {
    return new Promise((resolve) => {
        let confirmed = false;
        openModal({
            title,
            size: 'sm',
            bodyHtml: `<p class="confirm-message">${escapeHtml(message)}</p>`,
            footerHtml: `
                <button type="button" class="btn btn-ghost" data-modal-close>${escapeHtml(cancelLabel)}</button>
                <button type="button" class="btn ${danger ? 'btn-danger' : 'btn-primary'}" data-confirm>
                    ${escapeHtml(confirmLabel)}
                </button>`,
            onMount(modalEl) {
                modalEl.querySelector('[data-confirm]')?.addEventListener('click', () => {
                    confirmed = true;
                    closeModal();
                });
            },
            onClose() {
                resolve(confirmed);
            },
        });
    });
}

export function toast(message, variant = 'info', timeout = 3600) {
    const root = document.getElementById('toast-root');
    if (!root) return;
    const node = document.createElement('div');
    node.className = `toast toast-${variant}`;
    node.setAttribute('role', variant === 'error' ? 'alert' : 'status');
    const dot = document.createElement('span');
    dot.className = 'toast-dot';
    const text = document.createElement('span');
    text.textContent = String(message ?? '');
    node.append(dot, text);
    root.appendChild(node);
    requestAnimationFrame(() => node.classList.add('is-visible'));
    window.setTimeout(() => {
        node.classList.remove('is-visible');
        window.setTimeout(() => node.remove(), 220);
    }, timeout);
}
