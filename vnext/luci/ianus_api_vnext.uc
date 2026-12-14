'use strict';

import { popen } from 'fs';
import { cursor } from 'uci';

const GROUP = 'luci-app-ianus-vnext';
const CONTROL_CAP = 16384;
const OUTPUT_CAP = 131072;
const EVENTS_OUTPUT_CAP = 8192;
const IMPORT_CAP = 2 + 128 + 131072;
const RU_UPLOAD_CAP = 1048576;
const RU_DOWNLOAD_CAP = 19 * 20000;
const RU_STATUS_CAP = 4096;
const IP_OUTPUT_CAP = 65536;
const COMMANDS = {
    'import': { verb: 'IMPORT', cap: IMPORT_CAP, media: 'application/octet-stream', min: 4 },
    'ru-stage': { ru: 'stage', cap: RU_UPLOAD_CAP, media: 'application/octet-stream' },
    'ru-apply': { ru: 'apply', cap: 64, media: 'application/octet-stream', min: 64 },
    'ru-restore': { ru: 'restore', cap: 2, min: 2 },
    rename: { verb: 'RENAME', cap: CONTROL_CAP },
    reorder: { verb: 'REORDER', cap: CONTROL_CAP },
    delete: { verb: 'DELETE', cap: CONTROL_CAP },
    off: { verb: 'OFF', cap: CONTROL_CAP },
    enable: { verb: 'ENABLE', cap: CONTROL_CAP },
    connect: { verb: 'CONNECT', cap: CONTROL_CAP },
    dns: { verb: 'DNS', cap: 1048576 },
    overrides: { verb: 'OVERRIDES', cap: 131072 }
};
const HTTP_STATUS = {
    '200': 'OK', '201': 'Created', '202': 'Accepted',
    '400': 'Bad Request', '403': 'Forbidden', '404': 'Not Found',
    '405': 'Method Not Allowed', '408': 'Request Timeout', '409': 'Conflict',
    '411': 'Length Required', '413': 'Content Too Large',
    '415': 'Unsupported Media Type', '422': 'Unprocessable Content',
    '500': 'Internal Server Error', '503': 'Service Unavailable',
    '504': 'Gateway Timeout'
};

function hex_id(value) {
    return type(value) == 'string' && length(value) == 32 &&
        match(value, /^[0-9a-f]{32}$/) != null;
}

function events_cursor(value) {
    if (type(value) != 'string')
        return false;
    const matched = match(value, /^[1-9][0-9]{0,19}$/);
    return matched != null && matched[0] === value &&
        (length(value) < 20 || value <= '18446744073709551615');
}

function respond(status, data) {
    http.status(+status, HTTP_STATUS[status]);
    http.header('Cache-Control', 'no-store');
    http.prepare_content('application/json; charset=UTF-8');
    http.write(data);
}

function refusal(status, reason) {
    respond(status, sprintf('{"error":"%s"}\n', reason));
}

function ip_json(args) {
    const child = popen('exec /bin/busybox env -i /usr/libexec/ip-full -j ' + args, 're');
    if (child == null)
        return null;

    const data = child.read(IP_OUTPUT_CAP + 1);
    if (child.close() != 0 || type(data) != 'string' || length(data) > IP_OUTPUT_CAP)
        return null;
    return json(data);
}

function canonical_address(value) {
    const bytes = iptoarr(value);
    if (length(bytes) == 16 && join(',', slice(bytes, 0, 12)) == '0,0,0,0,0,0,0,0,0,0,255,255')
        return slice(bytes, 12);
    return bytes;
}

function shared_prefix(local, peer, bits) {
    if (type(bits) != 'int' || bits < 1 || bits > length(local) * 8)
        return false;

    for (let i = 0; bits > 0; i++, bits -= 8) {
        const shift = bits < 8 ? 8 - bits : 0;
        if ((local[i] >> shift) != (peer[i] >> shift))
            return false;
    }
    return true;
}

function lan_http_request() {
    // uhttpd supplies these addresses from the connection, outside HTTP headers.
    const local = canonical_address(http.getenv('SERVER_ADDR'));
    const peer = canonical_address(http.getenv('REMOTE_ADDR'));
    if (local == null || peer == null || length(local) != length(peer) ||
        arrtoip(local) == arrtoip(peer))
        return false;

    const lan = ubus.call('network.interface.lan', 'status', {});
    const device = lan?.l3_device;
    if (lan?.up !== true || type(device) != 'string' || device == 'lo' ||
        match(device, /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}$/) == null)
        return false;

    // The device is a validated interface name. The route arguments below are
    // reconstructed from binary addresses, so no request text enters the shell.
    const links = ip_json('address show dev ' + device);
    if (type(links) != 'array' || length(links) != 1 || links[0].ifname != device)
        return false;

    for (let address in (links[0].addr_info ?? [])) {
        if (arrtoip(canonical_address(address?.local)) != arrtoip(local) ||
            !shared_prefix(local, peer, address?.prefixlen))
            continue;
        const routes = ip_json('route get ' + arrtoip(peer) + ' from ' + arrtoip(local));
        if (type(routes) != 'array' || length(routes) != 1)
            return false;
        const route = routes[0];
        return route?.dev == device && route.gateway == null && route.via == null &&
            (route.type == null || route.type == 'unicast');
    }
    return false;
}

function import_allowed() {
    const https = http.getenv('HTTPS');
    if (https == 'on')
        return true;
    if (https != null && https != '' && https != 'off')
        return false;

    try {
        const config = cursor();
        return config?.get('ianus', 'awg_import') == 'awg_import' &&
            config.get('ianus', 'awg_import', 'allow_http_lan') === '1' &&
            lan_http_request();
    }
    catch (_) {
        return false;
    }
}

function ru_dispatch(action, bytes, read_only) {
    // Both arguments are drawn from the fixed route map and validated length.
    const args = action == 'stage' ? sprintf('stage %d', bytes) : action;
    const child = popen('exec /bin/busybox env -i /usr/libexec/ianus-vnext/ru-dataset ' + args, 're');
    if (child == null) {
        refusal('503', 'UNAVAILABLE');
        return;
    }

    const download = action == 'download';
    const cap = download ? RU_DOWNLOAD_CAP : RU_STATUS_CAP;
    const data = child.read(cap + 1);
    const exit_status = child.close();
    if (exit_status != 0 || type(data) != 'string' || length(data) == 0 || length(data) > cap ||
        (!download && (length(data) < 3 || index(data, '\n') != length(data) - 1))) {
        refusal(read_only ? '503' : '504', read_only ? 'RESULT_UNAVAILABLE' : 'UNKNOWN');
        return;
    }

    if (download) {
        http.header('Cache-Control', 'no-store');
        http.header('Content-Disposition', 'attachment; filename="ru-ipv4.txt"');
        http.prepare_content('text/plain; charset=UTF-8');
        http.write(data);
    }
    else {
        respond('200', data);
    }
}

function dispatch(...parts) {
    const route = parts[0];
    const ru_read = route == 'ru-info' ? 'info' : route == 'ru-download' ? 'download' : null;
    const policy = route == 'import-policy';
    const events = route == 'events';
    const read_only = route == 'status' || route == 'result' || ru_read != null || policy || events;
    const command = type(route) == 'string' ? COMMANDS[route] : null;
    const sid = ctx?.authsession;

    if (!hex_id(sid) || !hex_id(ctx?.authtoken)) {
        refusal('403', 'FORBIDDEN');
        return;
    }

    let session, acl;
    try {
        session = ubus.call('session', 'get', { ubus_rpc_session: sid });
        acl = ubus.call('session', 'access', { ubus_rpc_session: sid });
    }
    catch (_) {
        refusal('403', 'FORBIDDEN');
        return;
    }
    const permissions = acl?.['access-group']?.[GROUP] ?? [];
    if (session?.values?.token != ctx.authtoken ||
        !((read_only ? 'read' : 'write') in permissions)) {
        refusal('403', 'FORBIDDEN');
        return;
    }

    let valid_path = length(parts) == 1;
    if (route == 'result')
        valid_path = length(parts) == 2 && hex_id(parts[1]);
    else if (events && length(parts) == 2)
        valid_path = events_cursor(parts[1]);
    if (!valid_path ||
        (!read_only && type(command?.verb ?? command?.ru) != 'string')) {
        refusal('404', 'NOT_FOUND');
        return;
    }

    const method = read_only ? 'GET' : 'POST';
    if (http.getenv('REQUEST_METHOD') != method) {
        http.header('Allow', method);
        refusal('405', 'METHOD_NOT_ALLOWED');
        return;
    }
    // The stock CGI export list includes Authorization and omits custom headers.
    // The cookie session remains the authentication authority.
    if (!read_only && http.getenv('HTTP_AUTHORIZATION') != 'Ianus-CSRF ' + ctx.authtoken) {
        refusal('403', 'FORBIDDEN');
        return;
    }
    if (http.getenv('SCRIPT_NAME') != '/cgi-bin/luci' ||
        length(http.getenv('QUERY_STRING') ?? '') != 0 ||
        length(http.getenv('HTTP_TRANSFER_ENCODING') ?? '') != 0 ||
        length(http.getenv('HTTP_CONTENT_ENCODING') ?? '') != 0) {
        refusal('400', 'INVALID_REQUEST');
        return;
    }

    if (route == 'import' && !import_allowed()) {
        refusal('403', 'HTTPS_REQUIRED');
        return;
    }

    const declared = http.getenv('CONTENT_LENGTH');
    let bytes = 0;
    if (read_only) {
        if (declared != null && declared != '' && declared != '0') {
            refusal('400', 'INVALID_REQUEST');
            return;
        }
    }
    else {
        if (http.getenv('CONTENT_TYPE') != (command.media ?? 'application/json')) {
            refusal('415', 'UNSUPPORTED_MEDIA_TYPE');
            return;
        }
        if (declared == null || declared == '') {
            refusal('411', 'LENGTH_REQUIRED');
            return;
        }
        if (type(declared) != 'string' || match(declared, /^[1-9][0-9]*$/) == null) {
            refusal('400', 'INVALID_LENGTH');
            return;
        }
        if (length(declared) > 7 || +declared > command.cap) {
            refusal('413', 'TOO_LARGE');
            return;
        }
        bytes = +declared;
        if (bytes < (command.min ?? 1)) {
            refusal('400', 'INVALID_LENGTH');
            return;
        }
    }

    if (ru_read != null || command?.ru != null) {
        ru_dispatch(ru_read ?? command.ru, bytes, read_only);
        return;
    }

    if (policy) {
        respond('200', import_allowed() ? '{"allowed":true}\n' : '{"allowed":false}\n');
        return;
    }

    let verb = command?.verb;
    if (route == 'status')
        verb = 'STATUS';
    else if (route == 'result')
        verb = 'RESULT/' + parts[1];
    else if (events)
        verb = length(parts) == 1 ? 'EVENTS' : 'EVENTS/' + parts[1];
    // The allowlisted verb, validated route argument and byte count are safe shell words.
    // The relay inherits CGI stdin, waits for the owner's admission and reads it.
    // Neither the authentication material nor the body is passed in arguments.
    const child = popen(sprintf('exec /bin/busybox env -i /usr/libexec/ianus-http-relay %s %d', verb, bytes), 're');
    if (child == null) {
        refusal('503', 'UNAVAILABLE');
        return;
    }
    const outcome = child.read(4);
    // Limit the journal before materializing the CGI response, including its newline.
    const output_cap = events ? EVENTS_OUTPUT_CAP : OUTPUT_CAP + 1;
    const data = child.read(output_cap + 1);
    const exit_status = child.close();
    const code = substr(outcome ?? '', 0, 3);
    if (exit_status != 0 || outcome != code + '\n' || HTTP_STATUS[code] == null ||
        type(data) != 'string' || length(data) < 3 || length(data) > output_cap ||
        index(data, '\n') != length(data) - 1) {
        refusal(read_only ? '503' : '504', read_only ? 'RESULT_UNAVAILABLE' : 'UNKNOWN');
        return;
    }
    respond(code, data);
}

return { dispatch: dispatch };
