'use strict';

import { readfile } from 'fs';

const source = ARGV[0] ?? 'vnext/luci/ianus_api_vnext.uc';
const session_id = '11111111111111111111111111111111';
const csrf_token = '22222222222222222222222222222222';
const device = 'br-lan';
let env, setting, lan, links, routes, permissions, status, response, relay_calls;

global.ianus_policy_fixture = {
    popen: function(command) {
        if (index(command, 'ip-full -j address show dev br-lan') >= 0)
            return { read: () => sprintf('%J', links), close: () => 0 };
        if (index(command, 'ip-full -j route get ') >= 0)
            return { read: () => sprintf('%J', routes), close: () => 0 };
        if (index(command, 'ianus-http-relay IMPORT 4') < 0)
            die('unexpected child process');
        relay_calls++;
        return { read: cap => cap == 4 ? '200\n' : '{"admitted":true}\n', close: () => 0 };
    },
    cursor: () => ({
        get: (pkg, section, option) => pkg == 'ianus' && section == 'awg_import' ?
            (option == null ? 'awg_import' : option == 'allow_http_lan' ? setting : null) : null
    })
};
global.http = {
    getenv: key => env[key],
    status: code => { status = code; },
    header: () => {},
    prepare_content: () => {},
    write: data => { response += data; }
};
global.ubus = {
    call: (object, method) => object == 'network.interface.lan' ? lan :
        object != 'session' ? null :
        method == 'get' ? { values: { token: csrf_token } } :
        method == 'access' ? { 'access-group': { 'luci-app-ianus-vnext': permissions } } : null
};

const production = loadfile(source)();
if (type(production?.dispatch) != 'function')
    die('production module has no dispatch');
let instrumented = readfile(source);
instrumented = replace(instrumented, "import { popen } from 'fs';", 'const popen = global.ianus_policy_fixture.popen;');
instrumented = replace(instrumented, "import { cursor } from 'uci';", 'const cursor = global.ianus_policy_fixture.cursor;');
const api = loadstring(instrumented, { raw_mode: true })();

let count = 0;
function check(name, options, expected, body) {
    const policy = options.policy == true;
    env = {
        REQUEST_METHOD: policy ? 'GET' : 'POST',
        HTTP_AUTHORIZATION: 'Ianus-CSRF ' + csrf_token,
        SCRIPT_NAME: '/cgi-bin/luci',
        CONTENT_TYPE: 'application/octet-stream',
        CONTENT_LENGTH: policy ? '0' : '4',
        SERVER_ADDR: '192.168.77.1',
        REMOTE_ADDR: '192.168.77.22'
    };
    for (let key, value in (options.env ?? {}))
        env[key] = value;
    setting = options.setting;
    lan = options.lan ?? { up: true, l3_device: device };
    links = options.links ?? [{ ifname: device, addr_info: [{ local: '192.168.77.1', prefixlen: 24 }] }];
    routes = options.routes ?? [{ dev: device }];
    global.ctx = options.no_session ? null : { authsession: session_id, authtoken: csrf_token };
    permissions = options.read_only ? ['read'] : ['read', 'write'];
    status = null;
    response = '';
    relay_calls = 0;
    api.dispatch(policy ? 'import-policy' : 'import');

    if (status != expected || response != body || relay_calls != (expected == 200 && !policy ? 1 : 0))
        die(sprintf('%s: unexpected response %s %s, relay calls %d', name, status, response, relay_calls));
    count++;
}

const yes = '{"admitted":true}\n';
const blocked = '{"error":"HTTPS_REQUIRED"}\n';
const forbidden = '{"error":"FORBIDDEN"}\n';
check('HTTPS with HTTP off', { env: { HTTPS: 'on' }, setting: '0' }, 200, yes);
check('HTTPS with HTTP on', { env: { HTTPS: 'on' }, setting: '1' }, 200, yes);
check('HTTP with permission disabled', { setting: '0', env: { CONTENT_LENGTH: 'unread' } }, 403, blocked);
check('HTTP with absent option', {}, 403, blocked);
check('HTTP with invalid option', { setting: 'true' }, 403, blocked);
check('HTTP with a forwarded TLS header', { env: { HTTP_X_FORWARDED_PROTO: 'https' } }, 403, blocked);
check('HTTP from LAN with permission enabled', { setting: '1' }, 200, yes);
check('HTTP outside LAN with permission enabled', { setting: '1', env: { REMOTE_ADDR: '192.168.80.22' } }, 403, blocked);
check('HTTP directed to a non-LAN address', { setting: '1', env: { SERVER_ADDR: '192.168.77.2' } }, 403, blocked);
check('HTTP from a routed peer', { setting: '1', routes: [{ dev: device, gateway: '192.168.77.2' }] }, 403, blocked);
check('HTTP from a different interface', { setting: '1', routes: [{ dev: 'wan0' }] }, 403, blocked);
check('HTTP without a live LAN', { setting: '1', lan: { up: false, l3_device: device } }, 403, blocked);
check('HTTP with IPv4-mapped addresses', {
    setting: '1', env: { SERVER_ADDR: '::ffff:192.168.77.1', REMOTE_ADDR: '::ffff:192.168.77.22' }
}, 200, yes);
check('HTTP from an IPv6 LAN', {
    setting: '1', env: { SERVER_ADDR: 'fd00:46::1', REMOTE_ADDR: 'fd00:46::22' },
    links: [{ ifname: device, addr_info: [{ local: 'fd00:46::1', prefixlen: 64 }] }]
}, 200, yes);
check('HTTPS without an authenticated session', { env: { HTTPS: 'on' }, no_session: true }, 403, forbidden);
check('HTTPS without write permission', { env: { HTTPS: 'on' }, read_only: true }, 403, forbidden);
check('HTTP without CSRF', { setting: '1', env: { HTTP_AUTHORIZATION: null } }, 403, forbidden);
check('policy through disabled HTTP', { policy: true }, 200, '{"allowed":false}\n');
check('policy through enabled HTTP', { policy: true, setting: '1' }, 200, '{"allowed":true}\n');
check('policy through HTTPS', { policy: true, env: { HTTPS: 'on' } }, 200, '{"allowed":true}\n');
check('policy without an authenticated session', { policy: true, no_session: true }, 403, forbidden);
print('AWG_UPLOAD_POLICY_PASS checks=', count, '\n');
