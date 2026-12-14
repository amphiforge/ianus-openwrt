'use strict';
'require baseclass';

const commands = new Set([
    'rename', 'reorder', 'delete', 'off', 'enable', 'connect', 'dns', 'overrides'
]);

async function request(route, options) {
    const response = await fetch(L.url('ianus-api', ...route), {
        mode: 'same-origin',
        credentials: 'same-origin',
        cache: 'no-store',
        redirect: 'error',
        ...options
    });
    const data = await response.json();
    if (!data || typeof data !== 'object' || Array.isArray(data))
        throw new Error('Invalid Ianus response');
    return { httpStatus: response.status, data };
}

async function importPolicy() {
    try {
        const { httpStatus, data } = await request(['import-policy']);
        return httpStatus === 200 && typeof data.allowed === 'boolean' ? data.allowed : null;
    }
    catch (_) {
        return null;
    }
}

async function write(command, type, body, readRoute = 'status') {
    const token = L.env.token;
    if (typeof token !== 'string' || !/^[0-9a-f]{32}$/.test(token))
        throw new Error('LuCI session is unavailable');

    let result;
    try {
        result = await request([command], {
            method: 'POST',
            headers: { 'Content-Type': type, 'Authorization': 'Ianus-CSRF ' + token },
            body
        });
    }
    catch (_) {
        // The request can complete after the browser has lost the response.
    }
    if (result) {
        const outcome = result.data.outcome;
        const unknown = result.data.error === 'UNKNOWN' || outcome === 'unknown';
        const knownRefusal = result.httpStatus === 503 &&
            (outcome === 'not_saved' || outcome === 'unavailable' ||
                (readRoute === 'ru-info' && outcome === 'not_applied'));
        if (!unknown && (result.httpStatus < 500 || knownRefusal))
            return result;
    }

    let observed = null;
    try {
        observed = await request([readRoute]);
    }
    catch (_) {
        // Preserve the unknown outcome if the status request also fails.
    }
    return { ...(result || {}), unknown: true, observed };
}

return baseclass.extend({
    status() {
        return request(['status']);
    },

    result(operationId) {
        if (typeof operationId !== 'string' || !/^[0-9a-f]{32}$/.test(operationId))
            throw new Error('Invalid Ianus operation ID');
        return request(['result', operationId]);
    },

    events(before = null) {
        if (before === null)
            return request(['events']);
        if (typeof before !== 'string' || !/^[1-9][0-9]{0,19}$/.test(before) ||
            (before.length === 20 && before > '18446744073709551615'))
            throw new Error('Invalid Ianus event cursor');
        return request(['events', before]);
    },

    async submit(command, payload) {
        if (!commands.has(command))
            throw new Error('Invalid Ianus command');
        return write(command, 'application/json', JSON.stringify(payload));
    },

    importPolicy,

    async importProfile(name, file) {
        if (typeof name !== 'string' || !(file instanceof Blob) || file.size < 1 || file.size > 131072)
            throw new Error('Invalid Ianus profile import');
        const encodedName = new TextEncoder().encode(name);
        if (encodedName.length < 1 || encodedName.length > 128)
            throw new Error('Invalid Ianus profile name');
        // Check before handing any file bytes to fetch. The server checks again on POST.
        const allowed = await importPolicy();
        if (allowed !== true)
            return { data: { error: allowed === false ? 'HTTPS_REQUIRED' : 'IMPORT_POLICY_UNAVAILABLE' } };
        // The backend expects a big-endian name length, the UTF-8 name, and the original file bytes.
        const prefix = Uint8Array.of(0, encodedName.length);
        const body = new Blob([prefix, encodedName, file]);
        return write('import', 'application/octet-stream', body);
    },

    ruInfo() {
        return request(['ru-info']);
    },

    ruDownloadUrl() {
        return L.url('ianus-api', 'ru-download');
    },

    async ruStage(file) {
        if (!(file instanceof Blob) || file.size < 1 || file.size > 1048576)
            throw new Error('Invalid Ianus RU list file');
        return write('ru-stage', 'application/octet-stream', file, 'ru-info');
    },

    async ruApply(id) {
        if (typeof id !== 'string' || !/^[0-9a-f]{64}$/.test(id))
            throw new Error('Invalid Ianus RU list candidate');
        return write('ru-apply', 'application/octet-stream', id, 'ru-info');
    },

    ruRestore() {
        return write('ru-restore', 'application/json', '{}', 'ru-info');
    }
});
