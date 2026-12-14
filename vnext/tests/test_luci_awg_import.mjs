import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { createContext, runInContext } from 'node:vm';

const sources = Object.fromEntries(['ianus-api.js', 'ianus-view.js'].map(name =>
    [name, readFileSync(new URL('../luci/' + name, import.meta.url), 'utf8')]));

const status = {
    desired_generation: '0',
    registry_confirmed: true,
    vpn_enabled: false,
    profiles: [],
    wan_suffixes: [],
    rules: [],
    operations: []
};

function findAll(value, tag, content) {
    if (Array.isArray(value))
        return Array.from(value).flatMap(item => findAll(item, tag, content));
    if (!value || typeof value !== 'object')
        return [];
    return value.tag === tag && value.content === content ? [value] : findAll(value.content, tag, content);
}

function find(value, tag, content) {
    return findAll(value, tag, content)[0];
}

function harness(protocol, policy, initialStatus = status) {
    const calls = [];
    let currentStatus = initialStatus;
    let modal;
    const context = createContext({
        URL, Blob, TextEncoder,
        _: value => value,
        L: {
            env: { token: '0'.repeat(32) },
            hasViewPermission: () => true,
            url: (entry, ...parts) => '/' + [entry, ...parts].join('/')
        },
        window: { location: new URL(protocol + '://router.example.invalid:8080/cgi-bin/luci/admin/services/ianus-vnext') },
        E: (tag, attrs, content) => ({ tag, attrs, content, querySelectorAll: () => [] }),
        dom: { content: (element, value) => { element.content = value; } },
        ui: { showModal: (_title, content) => { modal = content; } },
        view: { extend: object => object },
        baseclass: { extend: object => object },
        fetch: async (route, options) => {
            calls.push({ route, options });
            switch (route) {
            case '/ianus-api/status': return { status: 200, json: async () => currentStatus };
            case '/ianus-api/enable':
                currentStatus = { ...currentStatus, vpn_enabled: true, awg_application: 'pending', target: null };
                return { status: 200, json: async () => ({ outcome: 'saved', application: 'pending' }) };
            case '/ianus-api/import-policy': return { status: 200, json: async () => ({ allowed: policy }) };
            case '/ianus-api/ru-info': return { status: 404, json: async () => ({}) };
            case '/ianus-api/import': return { status: 200, json: async () => ({ outcome: 'saved' }) };
            default: assert.fail('Unexpected request: ' + route);
            }
        }
    });
    runInContext("String.prototype.format = function (...args) { return this.replace(/%[ds]/g, () => args.shift()); };", context);
    function load(name) {
        return runInContext('(function () {\n' + sources[name] + '\n})()', context, { filename: name });
    }
    const api = load('ianus-api.js');
    context.api = api;
    const view = load('ianus-view.js');
    return {
        api, calls,
        render: async () => view.render(await view.load()),
        setPolicy: value => { policy = value; },
        setStatus: value => { currentStatus = value; },
        modal: () => modal
    };
}

test('HTTP denial disables upload and links to HTTPS on the router', async () => {
    const trial = harness('http', false);
    const tree = await trial.render();
    assert.equal(find(tree, 'button', 'Add profile').attrs.disabled, true);
    assert.equal(find(tree, 'a', 'Open Ianus over HTTPS to upload a profile.').attrs.href,
        'https://router.example.invalid/cgi-bin/luci/admin/services/ianus-vnext');
});

for (const protocol of ['http', 'https']) {
    test(protocol + ' permits upload when the server allows it', async () => {
        const trial = harness(protocol, true);
        const tree = await trial.render();
        const button = find(tree, 'button', 'Add profile');
        assert.equal(button.attrs.disabled, null);
        button.attrs.click();
        assert.equal(Boolean(find(trial.modal(), 'p', 'HTTP sends the profile and its private key without encryption.')),
            protocol === 'http');

        await trial.api.importProfile('vpn', new Blob(['synthetic']));
        const upload = trial.calls.at(-1);
        assert.equal(upload.route, '/ianus-api/import');
        assert.equal(upload.options.mode, 'same-origin');
        assert.equal(upload.options.redirect, 'error');
        assert.equal(upload.options.method, 'POST');
        assert.deepEqual(new Uint8Array(await upload.options.body.arrayBuffer()),
            new Uint8Array([0, 3, ...new TextEncoder().encode('vpnsynthetic')]));
    });
}

test('revoked or unconfirmed permission keeps file bytes out of fetch', async () => {
    const trial = harness('http', true);
    const tree = await trial.render();
    assert.equal(find(tree, 'button', 'Add profile').attrs.disabled, null);
    const file = new Blob(['synthetic']);
    trial.setPolicy(false);
    assert.equal((await trial.api.importProfile('vpn', file)).data.error, 'HTTPS_REQUIRED');
    trial.setPolicy('unexpected');
    assert.equal((await trial.api.importProfile('vpn', file)).data.error, 'IMPORT_POLICY_UNAVAILABLE');
    assert.equal(trial.calls.some(call => call.options.method === 'POST'), false);
});

const profiles = [
    { profile_id: 'a'.repeat(32), name: 'VPN A', revision: '1' },
    { profile_id: 'b'.repeat(32), name: 'VPN B', revision: '2' }
];

test('Connect waits for Enable to finish and reopens after applied status', async () => {
    const trial = harness('https', true, { ...status, profiles, target: null });
    const tree = await trial.render();
    await find(tree, 'button', 'Turn on VPN').attrs.click();
    const waiting = findAll(tree, 'button', 'Connect');
    assert.deepEqual(waiting.map(button => button.attrs.disabled), [true, true]);
    assert.equal(find(tree, 'button', 'Turn off VPN').attrs.disabled, null);
    for (const button of waiting)
        await button.attrs.click();
    assert.deepEqual(trial.calls.filter(call => call.options.method === 'POST').map(call => call.route),
        ['/ianus-api/enable']);

    trial.setStatus({ ...status, profiles, vpn_enabled: true, target: null, connected: true,
        active_profile: profiles[0].profile_id, awg_application: 'applied' });
    await find(tree, 'button', 'Refresh status').attrs.click();
    assert.deepEqual(findAll(tree, 'button', 'Connect').map(button => button.attrs.disabled), [null]);
});

test('a page opened during Enable keeps Connect disabled until status settles', async () => {
    const applying = { ...status, profiles, vpn_enabled: true, awg_application: 'pending', target: null };
    const trial = harness('https', true, applying);
    const tree = await trial.render();
    assert.deepEqual(findAll(tree, 'button', 'Connect').map(button => button.attrs.disabled), [true, true]);

    trial.setStatus({ ...applying, awg_application: 'refused' });
    await find(tree, 'button', 'Refresh status').attrs.click();
    assert.deepEqual(findAll(tree, 'button', 'Connect').map(button => button.attrs.disabled), [null, null]);
});
