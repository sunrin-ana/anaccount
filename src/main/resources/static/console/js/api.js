export function basicAuth(username, password) {
    const bytes = new TextEncoder().encode(`${username}:${password}`);
    let binary = '';
    for (const byte of bytes) {
        binary += String.fromCharCode(byte);
    }
    return `Basic ${btoa(binary)}`;
}

export function resolveUrl(path) {
    const trimmed = String(path || '').trim();
    if (!trimmed) return '';
    if (/^https?:\/\//i.test(trimmed)) return trimmed;
    return new URL(trimmed.startsWith('/') ? trimmed : `/${trimmed}`, window.location.origin).toString();
}

function hasHeader(headers, name) {
    const target = name.toLowerCase();
    return Object.keys(headers).some((key) => key.toLowerCase() === target);
}

/**
 * Sends an HTTP request and normalizes the response for the console UI.
 */
export async function sendRequest({
    method = 'GET',
    path,
    auth = 'session',
    mastercode = '',
    token = '',
    headers = {},
    body,
    contentType,
} = {}) {
    const url = resolveUrl(path);
    if (!url) {
        throw new Error('요청 경로를 입력해 주세요.');
    }

    const upperMethod = String(method || 'GET').toUpperCase();
    const finalHeaders = { Accept: 'application/json', ...headers };
    if (auth === 'mastercode') {
        if (!mastercode) {
            throw new Error('마스터코드를 먼저 입력해 주세요.');
        }
        finalHeaders.Authorization = `AnAMasterCode ${mastercode}`;
    } else if (auth === 'bearer') {
        if (!token) {
            throw new Error('Bearer 토큰을 입력하거나 발급해 주세요.');
        }
        finalHeaders.Authorization = `Bearer ${token}`;
    }
    // 'none' / 'session' add no Authorization header; explicit headers (e.g. Basic auth
    // for the token endpoint) are kept as provided by the caller.

    let requestBody;
    const bodyAllowed = upperMethod !== 'GET' && upperMethod !== 'HEAD';
    if (bodyAllowed && body !== undefined && body !== null && body !== '') {
        if (typeof body === 'string') {
            requestBody = body;
            if (!hasHeader(finalHeaders, 'Content-Type')) {
                finalHeaders['Content-Type'] = contentType || 'application/json';
            }
        } else if (typeof URLSearchParams !== 'undefined' && body instanceof URLSearchParams) {
            requestBody = body.toString();
            if (!hasHeader(finalHeaders, 'Content-Type')) {
                finalHeaders['Content-Type'] = 'application/x-www-form-urlencoded';
            }
        } else {
            requestBody = JSON.stringify(body);
            if (!hasHeader(finalHeaders, 'Content-Type')) {
                finalHeaders['Content-Type'] = 'application/json';
            }
        }
    }

    const started = performance.now();
    let response;
    try {
        response = await fetch(url, {
            method: upperMethod,
            headers: finalHeaders,
            body: requestBody,
            credentials: 'same-origin',
            redirect: 'follow',
        });
    } catch (error) {
        return {
            networkError: true,
            error: error?.message || String(error),
            ok: false,
            status: 0,
            statusText: 'Network Error',
            method: upperMethod,
            requestUrl: url,
            durationMs: Math.round(performance.now() - started),
        };
    }

    const durationMs = Math.round(performance.now() - started);
    const raw = await response.text();
    let json = null;
    if (raw) {
        try {
            json = JSON.parse(raw);
        } catch {
            json = null;
        }
    }
    const responseContentType = response.headers.get('content-type') || '';
    let finalPath = '';
    try {
        finalPath = new URL(response.url || url).pathname;
    } catch {
        finalPath = '';
    }
    const looksLikeLogin = response.redirected && finalPath === '/login';

    return {
        networkError: false,
        ok: response.ok,
        status: response.status,
        statusText: response.statusText,
        url: response.url || url,
        requestUrl: url,
        redirected: response.redirected,
        looksLikeLogin,
        contentType: responseContentType,
        headers: Object.fromEntries(response.headers.entries()),
        raw,
        json,
        bytes: new TextEncoder().encode(raw).length,
        durationMs,
        method: upperMethod,
    };
}

export function describeFailure(result) {
    if (!result) return '알 수 없는 오류가 발생했습니다.';
    if (result.networkError) {
        return `네트워크 오류: ${result.error}`;
    }
    if (result.looksLikeLogin) {
        return '로그인 페이지로 리다이렉트되었습니다. Google 로그인이 필요합니다.';
    }
    const data = result.json;
    if (data && typeof data === 'object') {
        const candidates = [data.message, data.error_description, data.detail, data.error, data.title];
        const message = candidates.find((value) => typeof value === 'string' && value.trim());
        if (message) {
            return message;
        }
    }
    if (result.raw && result.raw.trim() && !result.raw.trim().startsWith('<')) {
        return result.raw.trim().slice(0, 300);
    }
    return `${result.status} ${result.statusText}`.trim() || '요청에 실패했습니다.';
}

export function isAuthFailure(result) {
    return result && !result.networkError
        && (result.status === 401 || result.status === 403 || result.looksLikeLogin);
}

export function authFailureHint(result, authMode) {
    if (!result) return '';
    if (result.looksLikeLogin) {
        return '로그인 페이지로 이동되었습니다. Google 로그인 세션을 확인한 뒤 다시 시도해 주세요.';
    }
    if (result.status === 401 || result.status === 403) {
        switch (authMode) {
            case 'session':
                return '인증이 필요하거나 권한이 없습니다. Google 로그인 세션을 확인해 주세요.';
            case 'bearer':
                return 'Access Token이 만료되었거나 이 API에 대한 권한이 없습니다.';
            case 'mastercode':
                return '마스터코드가 만료되었거나 유효하지 않습니다. 사이드바에서 최신 코드를 입력해 주세요.';
            default:
                return '이 API는 인증이 필요합니다. 인증 방식을 선택해 주세요.';
        }
    }
    return '';
}
