import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { setImmediate } from 'node:timers/promises';
import { test } from 'node:test';
import { createContext, runInContext } from 'node:vm';

const sources = Object.fromEntries(['ianus-api.js', 'ianus-view.js'].map(name =>
    [name, readFileSync(new URL('../luci/' + name, import.meta.url), 'utf8')]));

function find(value, tag, content) {
    if (Array.isArray(value))
        return value.map(item => find(item, tag, content)).find(Boolean);
    if (value && typeof value === 'object')
        return value.tag === tag && (content === undefined || value.content === content) ? value :
            find(value.content, tag, content);
}

function harness(responses) {
    const calls = [];
    const context = createContext({
        _: value => value,
        L: {
            hasViewPermission: () => false,
            url: (entry, ...parts) => '/' + [entry, ...parts].join('/')
        },
        E: (tag, attrs, content) => ({
            tag, attrs, content,
            disabled: !!attrs?.disabled,
            value: tag === 'select' ? content[0].attrs.value : attrs?.value,
            querySelectorAll: () => []
        }),
        dom: { content: (element, value) => { element.content = value; } },
        view: { extend: object => object },
        baseclass: { extend: object => object },
        fetch: async (route, options) => {
            if (route === '/ianus-api/import-policy' || route === '/ianus-api/status')
                return { status: 503, json: async () => ({}) };
            calls.push({ route, options });
            const [status, data] = responses.shift();
            return { status, json: async () => data };
        }
    });
    runInContext("String.prototype.format = function (...args) { return this.replace(/%[ds]/g, () => args.shift()); };", context);
    function load(name) {
        return runInContext('(function () {\n' + sources[name] + '\n})()', context, { filename: name });
    }
    const api = load('ianus-api.js');
    context.api = api;
    const view = load('ianus-view.js');
    return { api, calls, render: async () => view.render(await view.load()) };
}

const wanEvent = {
    sequence: '3', run: '1', time_ms: '10000', wan_revision: '2', attempt: '0',
    kind: 'wan_changed', wan_phase: 'up', dns_changed: true, dns_confirmed: true, resolver_count: 2
};
const busyConnect = {
    sequence: '5', run: '1', time_ms: '14000', wan_revision: '2', attempt: '0',
    kind: 'awg_command', wan_phase: 'up', application: 'unchecked', command: 'connect',
    stage: 'admission', reason: 'command_in_progress', outcome: 'busy', count: 7
};
const refusedEnable = {
    sequence: '4', run: '1', time_ms: '12000', wan_revision: '2', attempt: '1',
    kind: 'awg_command', wan_phase: 'up', application: 'refused', command: 'enable',
    stage: 'handshake', reason: 'handshake_unconfirmed', outcome: 'saved', count: 1
};
const empty = { events: [], next_before: null, evicted: '0', dropped: '0' };

test('journal reads only on demand and replaces the page when loading older events', async () => {
    const trial = harness([
        [200, { events: [wanEvent], next_before: '3', evicted: '2', dropped: '4' }],
        [200, { ...empty, events: [{ ...wanEvent, sequence: '2', kind: 'service_started' }] }]
    ]);
    const tree = await trial.render();
    const refresh = find(tree, 'button', 'Refresh event log');
    const older = find(tree, 'button', 'Older events');
    const filter = find(tree, 'select');
    assert.deepEqual(trial.calls, []);
    assert.equal(older.disabled, true);
    assert.equal(filter.disabled, true);

    await Promise.all([refresh.attrs.click(), refresh.attrs.click()]);
    assert.equal(trial.calls.length, 1);
    assert.equal(trial.calls[0].route, '/ianus-api/events');
    assert.equal(trial.calls[0].options.method, undefined);
    assert.equal(trial.calls[0].options.cache, 'no-store');
    assert.ok(find(tree, 'strong', 'WAN DNS servers changed'));
    assert.ok(find(tree, 'p', '2 older events overwritten'));
    assert.ok(find(tree, 'p', '4 events dropped'));
    assert.equal(older.disabled, false);
    assert.equal(filter.disabled, false);

    filter.value = 'dns';
    filter.attrs.change();
    assert.ok(find(tree, 'p', 'No events from this source on the current page.'));
    assert.equal(trial.calls.length, 1);
    filter.value = 'all';
    filter.attrs.change();
    assert.ok(find(tree, 'strong', 'WAN DNS servers changed'));

    older.attrs.click();
    await setImmediate();
    assert.equal(trial.calls[1].route, '/ianus-api/events/3');
    assert.ok(find(tree, 'strong', 'Ianus started'));
    assert.equal(find(tree, 'strong', 'WAN DNS servers changed'), undefined);
    assert.equal(older.disabled, true);
});

test('journal distinguishes busy commands from refused application and filters AWG events locally', async () => {
    const busyPublication = { ...busyConnect, sequence: '2', time_ms: '9000', attempt: '2', count: 1,
        stage: 'publication', reason: 'publication_provider_active' };
    const trial = harness([[200, { ...empty, events: [busyConnect, refusedEnable, wanEvent, busyPublication] }]]);
    const tree = await trial.render();
    const refresh = find(tree, 'button', 'Refresh event log');
    await refresh.attrs.click();
    const rows = find(tree, 'ul').content;
    assert.ok(find(rows[0], 'strong', 'Connect'));
    assert.ok(find(rows[0], 'dd', 'Busy'));
    assert.ok(find(rows[0], 'dd', 'Accept command'));
    assert.ok(find(rows[0], 'dd', 'Another command is in progress'));
    assert.ok(find(rows[0], 'dd', '7'));
    assert.equal(find(rows[0], 'dt', 'Application'), undefined);
    assert.ok(find(rows[1], 'strong', 'Turn on VPN'));
    assert.ok(find(rows[1], 'dd', 'Saved'));
    assert.ok(find(rows[1], 'dd', 'Application failed'));
    assert.ok(find(rows[1], 'dd', 'Confirm AWG handshake'));
    assert.ok(find(rows[1], 'dd', 'No confirmed AWG handshake'));
    assert.ok(find(rows[1], 'div', 'Run 1, WAN revision 2, operation 1'));
    assert.equal(find(rows[1], 'dt', 'Occurrences'), undefined);
    assert.ok(find(rows[3], 'dd', 'Publish command'));
    assert.ok(find(rows[3], 'dd', 'A network check or DNS refresh is in progress'));

    const filter = find(tree, 'select');
    assert.ok(find(filter, 'option', 'AWG commands'));
    filter.value = 'awg';
    filter.attrs.change();
    assert.ok(find(tree, 'strong', 'Connect'));
    assert.ok(find(tree, 'strong', 'Turn on VPN'));
    assert.equal(find(tree, 'strong', 'WAN DNS servers changed'), undefined);
    assert.equal(trial.calls.length, 1);
});

test('journal rejects invalid AWG event fields and repeat counts', async () => {
    const invalid = [{ count: 0 }, { count: 256 }, { count: '7' }, { command: '__proto__' },
        { stage: 'unknown_stage' }, { reason: ['command_in_progress'] }, { outcome: undefined },
        { application: 'success' }];
    const trial = harness(invalid.map(fields => [200, { ...empty, events: [{ ...busyConnect, ...fields }] }]));
    const tree = await trial.render();
    const refresh = find(tree, 'button', 'Refresh event log');
    for (const fields of invalid) {
        await refresh.attrs.click();
        assert.ok(find(tree, 'p', 'Event log unavailable.'), Object.keys(fields)[0]);
        assert.equal(find(tree, 'strong', 'Connect'), undefined);
    }
});

test('empty journal differs from unavailable, busy and invalid responses', async () => {
    const trial = harness([
        [503, {}], [409, {}], [200, empty],
        [200, { ...empty, events: Array(17).fill(wanEvent) }]
    ]);
    const tree = await trial.render();
    const refresh = find(tree, 'button', 'Refresh event log');
    await refresh.attrs.click();
    assert.ok(find(tree, 'p', 'Event log unavailable.'));
    await refresh.attrs.click();
    assert.ok(find(tree, 'p', 'Event log is busy. Try again.'));
    await refresh.attrs.click();
    assert.ok(find(tree, 'p', 'No events available for this page.'));
    await refresh.attrs.click();
    assert.ok(find(tree, 'p', 'Event log unavailable.'));
});

test('event API permits only canonical positive unsigned 64-bit cursors', async () => {
    const trial = harness([[200, empty], [200, empty]]);
    for (const cursor of ['', '0', '01', '-1', '1/2', '1\n', '1;2', '18446744073709551616',
        '999999999999999999999', 42])
        assert.throws(() => trial.api.events(cursor), /Invalid Ianus event cursor/);

    assert.deepEqual(trial.calls, []);
    await trial.api.events('1');
    await trial.api.events('18446744073709551615');
    assert.deepEqual(trial.calls.map(call => call.route),
        ['/ianus-api/events/1', '/ianus-api/events/18446744073709551615']);
});
