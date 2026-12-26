const MASTER_CODE_KEY = 'ana.console.masterCode';
const BEARER_TOKEN_KEY = 'ana.console.bearerToken';

function readSession(key) {
    try {
        return sessionStorage.getItem(key) || '';
    } catch {
        return '';
    }
}

function writeSession(key, value) {
    try {
        if (value) {
            sessionStorage.setItem(key, value);
        } else {
            sessionStorage.removeItem(key);
        }
    } catch {
        // sessionStorage may be unavailable (privacy mode); keep the in-memory value only
    }
}

export const state = {
    masterCode: readSession(MASTER_CODE_KEY),
    bearerToken: readSession(BEARER_TOKEN_KEY),
};

export function setMasterCode(value) {
    state.masterCode = value || '';
    writeSession(MASTER_CODE_KEY, state.masterCode);
}

export function setBearerToken(value) {
    state.bearerToken = value || '';
    writeSession(BEARER_TOKEN_KEY, state.bearerToken);
}
