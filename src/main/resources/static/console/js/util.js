export function escapeHtml(value) {
    return String(value ?? '').replace(/[&<>"']/g, (ch) => ({
        '&': '&amp;',
        '<': '&lt;',
        '>': '&gt;',
        '"': '&quot;',
        "'": '&#39;',
    })[ch]);
}

export async function copyText(value) {
    const text = String(value ?? '');
    if (navigator.clipboard && window.isSecureContext) {
        try {
            await navigator.clipboard.writeText(text);
            return true;
        } catch {
            // fall through to the legacy fallback
        }
    }
    try {
        const textarea = document.createElement('textarea');
        textarea.value = text;
        textarea.setAttribute('readonly', '');
        textarea.style.position = 'fixed';
        textarea.style.top = '-9999px';
        textarea.style.opacity = '0';
        document.body.appendChild(textarea);
        textarea.select();
        const ok = document.execCommand('copy');
        textarea.remove();
        return ok;
    } catch {
        return false;
    }
}

export function formatBytes(bytes) {
    if (!Number.isFinite(bytes)) return '';
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
}

export function uniqueSorted(values) {
    return [...new Set((values || []).filter((value) => value !== null && value !== undefined && value !== ''))]
        .map((value) => String(value))
        .sort((a, b) => a.localeCompare(b));
}

export function parseLines(text) {
    return uniqueSorted(String(text || '').split(/\r?\n/).map((line) => line.trim()).filter(Boolean));
}

export function splitTokens(text) {
    return String(text || '')
        .split(/[\s,]+/)
        .map((token) => token.trim())
        .filter(Boolean);
}

export function prettyJson(value) {
    try {
        return JSON.stringify(value, null, 2);
    } catch {
        return String(value);
    }
}

export function looksLikeJsonObject(value) {
    return value !== null && typeof value === 'object' && !Array.isArray(value);
}

export const COPY_ICON = `
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
        <rect x="9" y="9" width="11" height="11" rx="2"/>
        <path d="M5 15V6a2 2 0 0 1 2-2h9"/>
    </svg>`;
