'use strict';
'require view';
'require ui';
'require dom';
'require ianus-api as api';

function button(label, handler, options = {}) {
    return E('button', {
        'type': 'button',
        'class': 'btn cbi-button cbi-button-' + (options.style || 'action'),
        'disabled': options.disabled || null,
        'click': handler
    }, label);
}

function field(label, value) {
    return [E('dt', {}, label), E('dd', {}, value)];
}

function confirmation(value) {
    if (value === true)
        return _('Yes');
    if (value === false)
        return _('No');
    return _('Unconfirmed');
}

function application(value) {
    switch (value) {
    case 'pending': return _('Applying');
    case 'applied': return _('Applied');
    case 'refused': return _('Application failed');
    case 'timeout': return _('Application timed out');
    case 'unknown': return _('Application unconfirmed');
    case 'superseded': return _('Superseded');
    default: return _('Application unchecked');
    }
}

function wanStatus(phase) {
    switch (phase) {
    case 'up': return _('Available');
    case 'degraded': return _('Degraded');
    case 'outage': return _('Unavailable');
    case 'recovering': return _('Recovering');
    default: return _('Unconfirmed');
    }
}

function dnsStatus(mode) {
    switch (mode) {
    case 'guarded': return _('AWG policy active');
    case 'direct': return _('WAN DNS');
    case 'recovery': return _('Recovery policy active');
    case 'no-upstream': return _('No upstream resolver');
    default: return _('Unconfirmed');
    }
}

function recoveryPhase(recovery) {
    switch (recovery?.phase) {
    case 'retry':
        return recovery.attempt > 0 ? _('Retrying current profile (%d of %d)').format(recovery.attempt, recovery.limit) :
            _('Preparing to retry current profile');
    case 'reserve': return _('Trying reserve profile');
    case 'settled': return _('Recovery finished');
    default: return null;
    }
}

function connectionSummary(current) {
    if (current?.wan === 'outage')
        return [_('WAN is unavailable')];
    if (current?.global_direct === true)
        return [_('Temporary direct routing'), _('IPv4 traffic normally sent through AWG is temporarily using WAN.')];
    if (current?.executor_reboot_required === true)
        return [_('Current status unconfirmed')];
    if (current?.connected === true)
        return [_('AWG connected'), _('For IPv4 internet traffic, RU-CIDR uses WAN and other destinations use AWG by default. IPv4 overrides take priority.')];
    if (current?.registry_confirmed === true) {
        if (current.vpn_enabled === false && current.awg_application === 'applied') {
            const direct = current.dns_mode === 'direct' && ['up', 'recovering'].includes(current.wan);
            return [_('VPN is off'), direct ? _('IPv4 internet traffic uses WAN directly.') : null];
        }
        if (current.vpn_enabled === true && current.recovery?.outcome === 'pending') {
            const phase = recoveryPhase(current.recovery);
            if (phase && current.recovery.phase !== 'settled')
                return [_('Recovering AWG'), phase];
        }
        if (current.awg_application === 'pending' && typeof current.vpn_enabled === 'boolean')
            return [current.vpn_enabled ? _('Connecting to AWG') : _('Turning off VPN')];
    }
    return [_('Current status unconfirmed')];
}

function eventNumber(value) {
    return typeof value === 'string' && /^(?:0|[1-9][0-9]{0,19})$/.test(value) &&
        (value.length < 20 || value <= '18446744073709551615');
}

const awgEventLabels = {
    command: {
        enable: _('Turn on VPN'),
        connect: _('Connect'),
        off: _('Turn off VPN'),
        capture_add: _('Add profile'),
        capture_replace: _('Replace profile'),
        rename: _('Rename profile'),
        reorder: _('Reorder profiles'),
        delete: _('Delete profile'),
        dns: _('Change DNS policy'),
        overrides: _('Change IPv4 overrides')
    },
    stage: {
        admission: _('Accept command'),
        publication: _('Publish command'),
        prerequisites: _('Check connection requirements'),
        profile: _('Load and check profile'),
        native: _('Configure AWG interface'),
        outer: _('Set up endpoint routing'),
        guard: _('Set up traffic protection'),
        handshake: _('Confirm AWG handshake'),
        health: _('Check tunnel connectivity'),
        dns: _('Apply DNS policy'),
        policy: _('Apply routing policy'),
        retirement: _('Remove previous connection'),
        complete: _('Complete')
    },
    reason: {
        none: null,
        command_in_progress: _('Another command is in progress'),
        tracking_busy: _('Operation tracking is busy'),
        publication_busy: _('Command publication is busy'),
        publication_reboot_required: _('The router needs to be restarted'),
        publication_target_changed: _('The selected profile or connection request changed'),
        publication_runtime_unknown: _('The current network state could not be confirmed'),
        publication_wan_retirement: _('Cleaning up the previous WAN connection'),
        publication_awg_active: _('Applying a VPN or routing change'),
        publication_awg_pending: _('A VPN or routing change is waiting to run'),
        publication_dns_pending: _('A DNS change is waiting to run'),
        publication_provider_active: _('A network check or DNS refresh is in progress'),
        stale: _('The selected revision changed'),
        rejected: _('Command rejected'),
        wan_unavailable: _('WAN is unavailable'),
        wan_changed: _('WAN changed during connection setup'),
        profile_unavailable: _('Profile unavailable'),
        profile_invalid: _('Profile is invalid'),
        resource_unavailable: _('Required resources unavailable'),
        native_refused: _('AWG interface configuration failed'),
        endpoint_unavailable: _('AWG endpoint unavailable'),
        routing_refused: _('Endpoint routing failed'),
        guard_refused: _('Traffic protection could not be applied'),
        handshake_unconfirmed: _('No confirmed AWG handshake'),
        health_unconfirmed: _('Tunnel connectivity could not be confirmed'),
        dns_baseline_unconfirmed: _('Initial DNS state could not be confirmed'),
        dns_refused: _('DNS policy could not be applied'),
        policy_refused: _('Routing policy could not be applied'),
        cleanup_unconfirmed: _('Connection cleanup could not be confirmed'),
        deadline: _('Time limit reached'),
        unconfirmed: _('Reason unconfirmed')
    }
};

function validAwgEvent(event) {
    return Object.entries(awgEventLabels).every(([key, labels]) =>
        typeof event[key] === 'string' && Object.prototype.hasOwnProperty.call(labels, event[key])) &&
        ['busy', 'invalid', 'stale', 'not_saved', 'unknown', 'saved', 'intent', 'captured',
            'input_mismatch', 'timeout', 'unavailable', 'in_progress'].includes(event.outcome) &&
        ['unchecked', 'pending', 'applied', 'refused', 'timeout', 'unknown', 'superseded'].includes(event.application) &&
        Number.isInteger(event.count) && event.count >= 1 && event.count <= 255;
}

function eventPage(response) {
    const data = response?.data;
    if (response?.httpStatus !== 200 || !Array.isArray(data?.events) || data.events.length > 16 ||
        !eventNumber(data.evicted) || !eventNumber(data.dropped) ||
        (data.next_before !== null && (!eventNumber(data.next_before) || data.next_before === '0')) ||
        !data.events.every(event => event &&
            [event.sequence, event.time_ms, event.run, event.wan_revision, event.attempt].every(eventNumber) &&
            (event.kind !== 'awg_command' || validAwgEvent(event))))
        return null;
    return data;
}

function eventTitle(event) {
    switch (event.kind) {
    case 'service_started': return _('Ianus started');
    case 'wan_changed':
        if (event.path_changed === true && event.dns_changed === true)
            return _('WAN path and DNS servers changed');
        if (event.path_changed === true)
            return _('WAN path changed');
        if (event.dns_changed === true)
            return _('WAN DNS servers changed');
        return _('WAN state changed');
    case 'dns_started': return _('DNS policy application started');
    case 'dns_finished': return _('DNS policy application finished');
    case 'awg_command': return awgEventLabels.command[event.command];
    default: return _('Unknown event');
    }
}

function eventDnsStage(stage) {
    switch (stage) {
    case 'policy': return _('Check policy');
    case 'service': return _('Find DNS service');
    case 'syntax': return _('Check configuration');
    case 'dispatch': return _('Restart DNS service');
    case 'retirement': return _('Wait for previous DNS process');
    case 'readback': return _('Verify DNS policy');
    case 'complete': return _('Complete');
    default: return _('Unconfirmed');
    }
}

function eventDnsMode(mode) {
    switch (mode) {
    case 'guarded': return _('Guarded');
    case 'direct': return _('Direct');
    case 'recovery': return _('Recovery');
    case 'no-upstream': return _('No upstream resolver');
    default: return _('Unconfirmed');
    }
}

function eventRow(event) {
    const time = Number(event.time_ms);
    const details = [];
    if (event.kind === 'wan_changed') {
        details.push(...field(_('WAN'), wanStatus(event.wan_phase)));
        const resolvers = event.resolver_count;
        if (event.dns_confirmed === true && Number.isInteger(resolvers) && resolvers >= 0 && resolvers <= 8)
            details.push(...field(_('Advertised DNS servers'), String(resolvers)));
    }
    if (event.kind === 'dns_started' || event.kind === 'dns_finished') {
        details.push(...field(_('DNS mode'), eventDnsMode(event.dns_mode)));
        if (event.dns_mode === 'direct')
            details.push(...field(_('Public DNS reserve configured'), confirmation(event.public_fallback)));
    }
    if (event.kind === 'dns_finished')
        details.push(...field(_('Result'), application(event.application)), ...field(_('Stage'), eventDnsStage(event.dns_stage)));
    if (event.kind === 'awg_command') {
        details.push(...field(_('Outcome'), outcome(event)), ...field(_('Stage'), awgEventLabels.stage[event.stage]));
        if (event.application !== 'unchecked')
            details.push(...field(_('Application'), application(event.application)));
        if (event.reason !== 'none')
            details.push(...field(_('Reason'), awgEventLabels.reason[event.reason]));
        if (event.count > 1)
            details.push(...field(_('Occurrences'), String(event.count)));
    }
    const context = event.kind === 'service_started' ? _('Run %s').format(event.run) :
        _('Run %s, WAN revision %s').format(event.run, event.wan_revision);
    const reference = event.kind === 'awg_command' ? _('%s, operation %s') : _('%s, attempt %s');
    return E('li', {}, [
        E('strong', {}, eventTitle(event)),
        ' · ', Number.isSafeInteger(time) ? _('%d s after boot').format(Math.floor(time / 1000)) : _('Time unconfirmed'),
        E('div', {}, event.attempt === '0' ? context : reference.format(context, event.attempt)),
        ...(details.length ? [E('dl', {}, details)] : [])
    ]);
}

function ntpHistory(value) {
    if (value?.state !== 'confirmed' || !Number.isSafeInteger(value.wall_seconds) ||
        !Number.isInteger(value.wall_nanoseconds) || value.wall_nanoseconds < 0 ||
        value.wall_nanoseconds >= 1000000000)
        return _('Unconfirmed');
    const source = value.source === 'step' ? _('Clock step') :
        value.source === 'correction' ? _('Clock correction') : null;
    const time = new Date(value.wall_seconds * 1000 + Math.floor(value.wall_nanoseconds / 1000000));
    return source && Number.isFinite(time.getTime()) ? '%s (%s)'.format(time.toLocaleString(), source) :
        _('Unconfirmed');
}

function outcome(data) {
    switch (data?.outcome ?? data?.error) {
    case 'saved': return _('Saved');
    case 'not_saved': return _('Not saved');
    case 'intent': return _('Connection request accepted');
    case 'captured': return _('File captured');
    case 'in_progress': return _('In progress');
    case 'busy': return _('Busy');
    case 'stale': return _('The selected revision changed. Review the current settings before submitting again.');
    case 'invalid':
    case 'parse':
    case 'input_mismatch':
    case 'INVALID_REQUEST':
    case 'INVALID_LENGTH': return _('Input rejected');
    case 'oversize':
    case 'TOO_LARGE': return _('Input too large');
    case 'incomplete':
    case 'timeout': return _('Request timed out');
    case 'result_unavailable': return _('Result no longer available');
    case 'FORBIDDEN': return _('Access denied');
    case 'unavailable':
    case 'UNAVAILABLE': return _('Service unavailable');
    default: return _('Result unconfirmed');
    }
}

function resultContent(data) {
    const rows = [field(_('Outcome'), outcome(data))];
    if (data?.operation_id) {
        rows.push(field(_('Operation'), data.operation_id),
            field(_('Accepted'), confirmation(data.accepted)),
            field(_('Saved'), confirmation(data.saved)),
            field(_('Application'), application(data.application)));
    }
    return E('dl', {}, rows.flat());
}

function actionSummary(command, result) {
    if (result.unknown)
        return _('The command result is unconfirmed. Check current status and operation details before trying again.');
    const data = result.data;
    if (command === 'import' && data?.error === 'HTTPS_REQUIRED')
        return _('Profile upload is blocked by the current transport policy.');
    if (command === 'import' && data?.error === 'IMPORT_POLICY_UNAVAILABLE')
        return _('Upload permission could not be confirmed. Refresh status and try again.');
    if (command === 'import' && data?.outcome === 'saved')
        return _('Profile saved. The connection status above shows whether AWG is active.');
    if (['applied', 'pending', 'refused', 'timeout', 'unknown', 'superseded'].includes(data?.application) &&
        (data.outcome === 'saved' || data.outcome === 'intent'))
        return '%s. %s.'.format(outcome(data), application(data.application));
    return outcome(data);
}

function statusData(response) {
    const data = response?.data;
    return response?.httpStatus === 200 && typeof data?.desired_generation === 'string' &&
        Array.isArray(data.profiles) && Array.isArray(data.wan_suffixes) &&
        Array.isArray(data.rules) && Array.isArray(data.operations) ? data : null;
}

function httpsPageUrl() {
    const url = new URL(window.location.href);
    url.protocol = 'https:';
    url.port = '';
    url.search = '';
    url.hash = '';
    return url.href;
}

function ruCandidate(data) {
    return typeof data?.id === 'string' && /^[0-9a-f]{64}$/.test(data.id) &&
        Number.isSafeInteger(data.prefixes) && data.prefixes > 0 &&
        Number.isSafeInteger(data.input_prefixes) && data.input_prefixes >= data.prefixes;
}

function ruInfoData(response) {
    const data = response?.data;
    return response?.httpStatus === 200 && data?.available === true &&
        (data.source === 'bundled' || data.source === 'custom') &&
        Number.isSafeInteger(data.prefixes) && data.prefixes > 0 &&
        (data.version === null || typeof data.version === 'string') &&
        typeof data.sha256 === 'string' && /^[0-9a-f]{64}$/.test(data.sha256) &&
        typeof data.verified === 'boolean' && (data.pending === null || ruCandidate(data.pending)) ? data : null;
}

function ruOutcome(command, result, info) {
    const data = result?.data;
    const received = result?.httpStatus >= 200 && result.httpStatus < 300;
    if (!result?.unknown) {
        switch (data?.outcome ?? data?.error) {
        case 'ready':
            if (command === 'stage' && received && ruCandidate(data.pending)) {
                if (info && info.pending?.id !== data.pending.id)
                    return _('The checked list changed. Review the current candidate before applying.');
                return _('List checked. %d input prefixes, %d after normalization.').format(
                    data.pending.input_prefixes, data.pending.prefixes);
            }
            break;
        case 'applied':
            if (command !== 'stage' && received)
                return _('RU-CIDR list applied.');
            break;
        case 'invalid':
            return Number.isSafeInteger(data.line) && data.line > 0 ?
                _('Invalid RU-CIDR entry on line %d.').format(data.line) : _('Invalid RU-CIDR file.');
        case 'stale': return _('The checked list changed. Review the current candidate before applying.');
        case 'not_applied': return _('The RU-CIDR change was not applied.');
        case 'too_large':
        case 'TOO_LARGE': return _('The RU-CIDR file exceeds the allowed size.');
        case 'incomplete':
        case 'INCOMPLETE_BODY': return _('The RU-CIDR file upload was incomplete.');
        case 'busy':
        case 'FORBIDDEN':
        case 'unavailable':
        case 'UNAVAILABLE': return outcome(data);
        }
    }
    return _('The RU-CIDR result is unconfirmed. Review the list and its verification status before trying again.');
}

function lines(text) {
    return text.split(/\r?\n/).map(line => line.trim()).filter(Boolean);
}

function displayName(profile) {
    return profile.name || profile.profile_id;
}

return view.extend({
    handleSave: null,
    handleSaveApply: null,
    handleReset: null,

    async load() {
        const [status, importAllowed] = await Promise.all([
            api.status().catch(() => null), api.importPolicy()
        ]);
        return { status: statusData(status), importAllowed };
    },

    render(initial) {
        let state = initial.status;
        let importAllowed = initial.importAllowed;
        let ru = null;
        let ruReadIssue = null;
        let ruRead = 0;
        let pending = false;
        let confirmedRead = Boolean(state);
        let lastStatusRead = state ? new Date() : null;
        let lastCommandResult = null;
        const writable = L.hasViewPermission();
        const summary = E('div');
        const feedback = E('div', { 'role': 'status', 'aria-atomic': 'true' });
        const body = E('div');

        function canWrite() {
            return writable && confirmedRead && state?.registry_confirmed === true &&
                state.registry_write_blocked !== true && state.executor_reboot_required !== true && !pending;
        }

        function canConnect() {
            return canWrite() && state.vpn_enabled === true && state.target === null &&
                state.awg_application !== 'pending';
        }

        function canImport() {
            return canWrite() && importAllowed === true && state.profiles.length < 32;
        }

        async function readImportPolicy() {
            importAllowed = await api.importPolicy();
        }

        async function readStatus(response) {
            try {
                const observed = statusData(response) || statusData(await api.status());
                confirmedRead = Boolean(observed);
                if (observed) {
                    state = observed;
                    lastStatusRead = new Date();
                }
            }
            catch (_) {
                confirmedRead = false;
            }
        }

        async function readRuInfo(response) {
            const read = ++ruRead;
            if (!response) {
                try {
                    response = await api.ruInfo();
                }
                catch (_) {
                    // A previous response may have been confirmed before this read failed.
                }
            }
            if (read !== ruRead)
                return;
            const info = ruInfoData(response);
            const unsupported = response?.httpStatus === 404 ||
                (response?.httpStatus === 200 && response.data?.available === false);
            const supported = response?.httpStatus === 200 && response.data?.available === true;
            ruReadIssue = !info && !unsupported && (supported || ru || ruReadIssue) ?
                (supported && response.data.outcome === 'busy' ? 'busy' : 'unavailable') : null;
            ru = info;
        }

        async function refresh() {
            if (pending)
                return;
            pending = true;
            paint();
            await Promise.all([readStatus(), readRuInfo(), readImportPolicy()]);
            pending = false;
            paint();
        }

        async function submit(command, payload) {
            if (command === 'connect' ? !canConnect() : !canWrite())
                return;
            if (command === 'import' && !canImport())
                return;
            pending = true;
            paint();
            let result;
            try {
                result = command === 'import' ? await api.importProfile(payload.name, payload.file) :
                    await api.submit(command, payload);
            }
            catch (_) {
                result = { unknown: true };
            }
            await readStatus(result.observed);
            if (command === 'import' && result.data?.error === 'HTTPS_REQUIRED')
                importAllowed = false;
            if (command === 'import' && result.data?.error === 'IMPORT_POLICY_UNAVAILABLE')
                importAllowed = null;
            lastCommandResult = result.data?.operation_id ? result.data : null;
            dom.content(feedback, E('p', {}, [_('Last action'), ' · ', actionSummary(command, result)]));
            pending = false;
            paint();
        }

        async function submitRu(command, send) {
            if (!canWrite() || !ru)
                return;
            pending = true;
            paint();
            let result;
            try {
                result = await send();
            }
            catch (_) {
                // Refresh the state before another deliberate action.
            }
            await Promise.all([readStatus(), readRuInfo(result?.observed)]);
            lastCommandResult = null;
            dom.content(feedback, E('p', {}, [_('Last action'), ' · ', ruOutcome(command, result, ru)]));
            pending = false;
            paint();
        }

        function edit(title, editor, payload, save = _('Save'), dispatch = submit) {
            const error = E('p', { 'role': 'alert' });
            ui.showModal(title, [
                editor,
                error,
                E('div', { 'class': 'right' }, [
                    button(_('Cancel'), () => ui.hideModal()),
                    ' ',
                    button(save, () => {
                        const values = payload();
                        if (!values) {
                            dom.content(error, _('Check the input format.'));
                            return;
                        }
                        ui.hideModal();
                        void dispatch(values.command, values.data);
                    }, { style: 'apply' })
                ])
            ]);
        }

        function rename(profile) {
            const input = E('input', {
                'type': 'text', 'class': 'cbi-input-text', 'aria-label': _('Profile name')
            });
            input.value = profile.name;
            edit(_('Rename profile'), input, () =>
                new TextEncoder().encode(input.value).length <= 128 ? {
                    command: 'rename', data: { profile_id: profile.profile_id, name: input.value }
                } : null);
        }

        function addProfile() {
            const name = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'maxlength': '128' });
            const file = E('input', {
                'type': 'file', 'accept': '.conf,text/plain,application/octet-stream',
                'change': () => {
                    const selected = file.files[0];
                    if (!name.value && selected && /\.conf$/i.test(selected.name))
                        name.value = selected.name.replace(/\.conf$/i, '');
                }
            });
            edit(_('Add profile'), E('div', {}, [
                ...(window.location.protocol === 'http:' ? [
                    E('p', {}, _('HTTP sends the profile and its private key without encryption.'))
                ] : []),
                E('p', {}, [E('label', {}, [_('AmneziaWG .conf file (up to 128 KiB)'), ' ', file])]),
                E('p', {}, [E('label', {}, [_('Profile name'), ' ', name])])
            ]), () => {
                const selected = file.files[0];
                const nameBytes = new TextEncoder().encode(name.value).length;
                if (!selected || !/\.conf$/i.test(selected.name) || selected.size < 1 || selected.size > 131072 ||
                    nameBytes < 1 || nameBytes > 128)
                    return null;
                return { command: 'import', data: { name: name.value, file: selected } };
            });
        }

        function remove(profile) {
            let consequence;
            if (state.profiles.length === 1)
                consequence = _('This is the last VPN profile. Internet access will use the WAN directly when it is available.');
            else if (state.active_profile === profile.profile_id)
                consequence = _('The current VPN connection may be interrupted. Ianus will try the remaining profiles and may temporarily use the WAN directly.');
            else if (state.target === profile.profile_id)
                consequence = _('This profile has been requested for connection. Deleting it will cancel that request.');
            else
                consequence = _('This profile will be removed from the available VPN connection options.');
            ui.showModal(_('Delete profile'), [
                E('p', {}, [_('Delete this profile?'), ' ', displayName(profile)]),
                E('p', {}, consequence),
                E('div', { 'class': 'right' }, [
                    button(_('Cancel'), () => ui.hideModal()),
                    ' ',
                    button(_('Delete'), () => {
                        ui.hideModal();
                        void submit('delete', {
                            profile_id: profile.profile_id, expected_revision: profile.revision
                        });
                    }, { style: 'negative' })
                ])
            ]);
        }

        function move(index, offset) {
            const profileIds = state.profiles.map(profile => profile.profile_id);
            const other = index + offset;
            [profileIds[index], profileIds[other]] = [profileIds[other], profileIds[index]];
            return submit('reorder', {
                expected_order_revision: state.order_revision, profile_ids: profileIds
            });
        }

        function editList(command, current) {
            const dns = command === 'dns';
            const input = E('textarea', { 'rows': 12, 'cols': 44, 'class': 'cbi-input-text' });
            input.value = dns ? current.wan_suffixes.join('\n') :
                current.rules.map(rule => rule.cidr + ' ' + rule.route).join('\n');
            const instructions = dns ? _('Enter one DNS suffix per line.') :
                _('Enter one IPv4 CIDR and route per line. Use “direct” or “awg” for the route.');
            edit(dns ? _('Edit DNS suffixes') : _('Edit IPv4 rules'),
                E('label', {}, [E('div', {}, instructions), input]), () => {
                    const entries = lines(input.value);
                    if (entries.length > 256 || (dns && entries.some(entry => entry.length > 253)))
                        return null;
                    if (dns)
                        return { command, data: {
                            expected_dns_revision: current.dns_revision, wan_suffixes: entries
                        } };
                    const rules = [];
                    for (const entry of entries) {
                        const [cidr, route, extra] = entry.split(/[ \t]+/);
                        if (extra !== undefined || !['direct', 'awg'].includes(route))
                            return null;
                        rules.push({ cidr, route });
                    }
                    return { command, data: {
                        expected_overrides_revision: current.overrides_revision, rules
                    } };
                });
        }

        function profilesSection(current) {
            const enabled = canWrite();
            const connectEnabled = canConnect();
            const count = current.profiles.length;
            const add = button(_('Add profile'), addProfile, {
                disabled: !canImport(), style: count ? 'action' : 'apply'
            });
            const uploadControls = [add];
            if (enabled && count < 32 && importAllowed === false && window.location.protocol === 'http:')
                uploadControls.push(E('p', {}, E('a', { href: httpsPageUrl() },
                    _('Open Ianus over HTTPS to upload a profile.'))));
            if (enabled && count < 32 && importAllowed === null)
                uploadControls.push(E('p', {}, _('Upload permission could not be confirmed. Refresh status and try again.')));
            const title = E('h3', {}, _('Profiles'));
            if (!count) {
                return E('section', { 'class': 'cbi-section' }, [
                    title, E('p', {}, _('Add an AmneziaWG profile to use with the VPN.')), ...uploadControls
                ]);
            }

            const rows = current.profiles.map((profile, index) => {
                const primary = confirmedRead && current.registry_confirmed === true && index === 0;
                const active = confirmedRead && current.connected === true &&
                    current.active_profile === profile.profile_id;
                const requested = confirmedRead && current.target === profile.profile_id;
                const labels = [
                    primary ? _('Primary') : null,
                    active ? _('Active') : null,
                    requested ? _('Requested') : null
                ].filter(label => label !== null);
                const connect = confirmedRead && !active && current.vpn_enabled === true ? [button(_('Connect'),
                    () => submit('connect', { profile_id: profile.profile_id, expected_revision: profile.revision }),
                    { disabled: !connectEnabled, style: 'apply' })] : [];
                const more = E('details', { 'data-ianus-disclosure': `profile-${profile.profile_id}` }, [
                    E('summary', {}, _('More actions')),
                    E('div', { 'style': 'display: flex; flex-wrap: wrap; gap: .35rem; margin-top: .35rem' }, [
                        button(_('Move up'), () => move(index, -1), { disabled: !enabled || index === 0 }),
                        button(_('Move down'), () => move(index, 1), { disabled: !enabled || index === count - 1 }),
                        button(_('Rename'), () => rename(profile), { disabled: !enabled }),
                        button(_('Delete'), () => remove(profile), { disabled: !enabled, style: 'negative' })
                    ])
                ]);
                return E('li', { 'style': 'display: flex; align-items: flex-start; flex-wrap: wrap; ' +
                    'gap: .4rem .8rem; padding: .6rem 0; border-top: 1px solid ' +
                    'color-mix(in srgb, currentColor 20%, transparent)' }, [
                    E('div', { 'style': 'flex: 1 1 14rem; min-width: 0; overflow-wrap: anywhere' }, [
                        E('strong', {}, displayName(profile)),
                        ...labels.map(label => E('div', { 'style': 'font-size: .875em' }, label))
                    ]),
                    ...connect, more
                ]);
            });
            return E('section', { 'class': 'cbi-section' }, [
                title, ...uploadControls,
                ...(count > 1 ? [E('p', {}, _('Ianus tries other profiles in this order.'))] : []),
                E('ol', { 'role': 'list', 'style': 'list-style: none; padding: 0; margin: .75rem 0 0' }, rows)
            ]);
        }

        function networkSection(current) {
            function list(label, description, editLabel, disclosure, values, command) {
                return E('div', { 'style': 'margin-bottom: 0.75em' }, [
                    E('details', { 'data-ianus-disclosure': disclosure }, [
                        E('summary', {}, [label, ' (', String(values.length), ')']),
                        values.length ? E('pre', { 'style': 'white-space: pre-wrap; overflow-wrap: anywhere' },
                            values.join('\n')) : E('p', {}, _('Empty list'))
                    ]),
                    E('p', {}, description),
                    button(editLabel, () => editList(command, current), { disabled: !canWrite() })
                ]);
            }
            return E('section', { 'class': 'cbi-section' }, [
                E('h3', {}, _('Network policy')),
                list(_('WAN DNS suffixes'),
                    _('Use WAN DNS for matching domains and subdomains. Site traffic follows the routing policy.'),
                    _('Edit DNS suffixes'), 'network-wan-dns', current.wan_suffixes, 'dns'),
                list(_('IPv4 routing overrides'),
                    _('Choose direct WAN or VPN for IPv4 destinations in split mode.'),
                    _('Edit IPv4 overrides'), 'network-ipv4-overrides',
                    current.rules.map(rule => rule.cidr + ' ' + rule.route), 'overrides')
            ]);
        }

        function stageRu() {
            const file = E('input', { 'type': 'file', 'accept': '.txt,text/plain,application/octet-stream' });
            edit(_('Check a RU-CIDR file'), E('label', {}, [
                _('IPv4 CIDR text file (up to 1 MiB)'), ' ', file
            ]), () => {
                const selected = file.files[0];
                return selected && selected.size > 0 && selected.size <= 1048576 ?
                    { command: 'stage', data: selected } : null;
            }, _('Check file'), (command, selected) => submitRu(command, () => api.ruStage(selected)));
        }

        function restoreRu() {
            ui.showModal(_('Restore the built-in RU-CIDR list?'), [
                E('p', {}, _('Using the built-in list can change which connections go through the WAN or VPN.')),
                E('div', { 'class': 'right' }, [
                    button(_('Cancel'), () => ui.hideModal()), ' ',
                    button(_('Restore built-in list'), () => {
                        ui.hideModal();
                        void submitRu('restore', () => api.ruRestore());
                    }, { style: 'negative' })
                ])
            ]);
        }

        function ruSection(info) {
            const title = E('h3', {}, _('RU-CIDR'));
            if (!info)
                return E('section', { 'class': 'cbi-section' }, [title, E('p', {}, ruReadIssue === 'busy' ?
                    _('RU-CIDR is busy. Refresh status to check again.') : _('RU-CIDR status unavailable.'))]);
            const writableRu = canWrite();
            const candidate = info.pending;
            const summary = [
                info.source === 'bundled' ? _('Built-in') : _('Custom'),
                info.prefixes === 1 ? _('1 IPv4 prefix') : _('%d IPv4 prefixes').format(info.prefixes),
                info.verified ? _('Verified') : _('Unconfirmed')
            ];
            if (info.version)
                summary.push(_('Version %s').format(info.version));
            const download = info.verified && !pending ? E('a', {
                'class': 'btn cbi-button cbi-button-action', 'href': api.ruDownloadUrl(), 'download': 'ru-ipv4.txt'
            }, _('Download active list')) : button(_('Download active list'), null, { disabled: true });
            return E('section', { 'class': 'cbi-section' }, [
                title,
                E('p', {}, summary.join(' · ')),
                E('div', { 'style': 'display: flex; flex-wrap: wrap; gap: 0.5em' }, [
                    download,
                    button(_('Replace list'), stageRu, { disabled: !writableRu })
                ]),
                ...(candidate ? [
                    E('p', {}, _('Ready to apply. %d input prefixes, %d after normalization.').format(
                        candidate.input_prefixes, candidate.prefixes)),
                    button(_('Apply checked list'), () => {
                        if (ru?.pending?.id === candidate.id)
                            void submitRu('apply', () => api.ruApply(candidate.id));
                    }, { disabled: !writableRu, style: 'apply' })
                ] : []),
                E('details', { 'data-ianus-disclosure': 'ru-details', 'style': 'margin-top: 0.75em' }, [
                    E('summary', {}, _('Details')),
                    E('dl', {}, field(_('SHA-256'), E('code', { 'style': 'overflow-wrap: anywhere' }, info.sha256))),
                    button(_('Restore built-in list'), restoreRu, {
                        disabled: !writableRu || (info.source === 'bundled' && info.verified)
                    })
                ])
            ]);
        }

        function operationSection(current) {
            const ids = current.operations.filter(id => typeof id === 'string' && /^[0-9a-f]{32}$/.test(id));
            if (!ids.length && !lastCommandResult)
                return null;
            const selection = E('select', {
                'class': 'cbi-input-select', 'aria-label': _('Operation'), 'style': 'max-width: 100%'
            },
                ids.map(id => E('option', { 'value': id }, id)));
            const detail = E('div', { 'aria-live': 'polite' });
            return E('details', { 'data-ianus-disclosure': 'operations', 'class': 'cbi-section' }, [
                E('summary', {}, _('Operation details')),
                lastCommandResult ? E('div', {}, [E('h4', {}, _('Last command')), resultContent(lastCommandResult)]) : null,
                ids.length ? E('div', {}, [
                    selection,
                    ' ',
                    button(_('View outcome'), async () => {
                        const selected = selection.value;
                        try {
                            const result = await api.result(selected);
                            if (selection.value === selected)
                                dom.content(detail, resultContent(result.data));
                        }
                        catch (_) {
                            if (selection.value === selected)
                                dom.content(detail, E('p', {}, _('Result unavailable')));
                        }
                    }),
                    detail
                ]) : null
            ].filter(child => child != null));
        }

        function eventSection() {
            let loading = false;
            let page = null;
            const sources = {
                service_started: 'service', wan_changed: 'wan',
                dns_started: 'dns', dns_finished: 'dns', awg_command: 'awg'
            };
            const note = E('div', { 'role': 'status', 'aria-atomic': 'true' });
            const list = E('div');
            const recent = button(_('Refresh event log'), () => load(null));
            const older = button(_('Older events'), () => {
                if (page?.next_before != null)
                    void load(page.next_before);
            }, { disabled: true });
            const filter = E('select', { 'class': 'cbi-input-select', 'disabled': true, 'change': paintEvents }, [
                E('option', { 'value': 'all' }, _('All sources')),
                E('option', { 'value': 'service' }, _('Ianus service')),
                E('option', { 'value': 'wan' }, _('WAN')),
                E('option', { 'value': 'dns' }, _('DNS')),
                E('option', { 'value': 'awg' }, _('AWG commands'))
            ]);

            function paintEvents() {
                const events = filter.value === 'all' ? page.events :
                    page.events.filter(event => sources[event.kind] === filter.value);
                dom.content(list, events.length ? E('ul', {}, events.map(eventRow)) :
                    E('p', {}, page.events.length ? _('No events from this source on the current page.') :
                        _('No events available for this page.')));
            }

            async function load(before) {
                if (loading)
                    return;
                loading = true;
                recent.disabled = true;
                older.disabled = true;

                try {
                    const response = await api.events(before);
                    const received = eventPage(response);
                    if (received) {
                        page = received;
                        const notices = [];
                        if (page.evicted !== '0')
                            notices.push(E('p', {}, _('%s older events overwritten').format(page.evicted)));
                        if (page.dropped !== '0')
                            notices.push(E('p', {}, _('%s events dropped').format(page.dropped)));
                        dom.content(note, notices);
                        filter.disabled = false;
                        paintEvents();
                    }
                    else {
                        dom.content(note, E('p', {}, response.httpStatus === 409 ?
                            _('Event log is busy. Try again.') : _('Event log unavailable.')));
                    }
                }
                catch (_) {
                    dom.content(note, E('p', {}, _('Event log unavailable.')));
                }
                finally {
                    loading = false;
                    recent.disabled = false;
                    older.disabled = page?.next_before == null;
                }
            }

            return E('details', { 'class': 'cbi-section' }, [
                E('summary', {}, _('Event log')), recent, ' ', older, ' ',
                E('label', {}, [_('Filter this page by source'), ' ', filter]), note, list
            ]);
        }

        function connectionSection(current) {
            const [headline, explanation] = connectionSummary(current);
            const active = current?.connected === true ?
                current.profiles.find(profile => profile.profile_id === current.active_profile) : null;
            const saved = current?.registry_confirmed === true && typeof current.vpn_enabled === 'boolean';
            const enabled = current?.vpn_enabled === true;
            return E('section', { 'class': 'cbi-section', 'aria-label': _('Connection status') }, [
                E('div', { 'aria-live': 'polite', 'aria-atomic': 'true' }, [
                    E('h3', {}, headline),
                    active ? E('p', { 'style': 'overflow-wrap: anywhere' }, [E('strong', {}, displayName(active))]) : null,
                    explanation ? E('p', {}, explanation) : null,
                    current ? E('p', {}, [_('WAN'), ' · ', wanStatus(current.wan), ' · ',
                        _('VPN setting'), ' · ', saved ? (enabled ? _('On') : _('Off')) : _('Unconfirmed')]) : null,
                    lastStatusRead ? E('p', {}, (current ? _('Checked at %s') : _('Last successful read at %s'))
                        .format(lastStatusRead.toLocaleTimeString())) : null
                ].filter(child => child != null)),
                current?.registry_confirmed === false ?
                    E('p', {}, _('The current saved registry could not be confirmed.')) : null,
                current?.registry_write_blocked === true ? E('p', {}, _('The registry is awaiting recovery.')) : null,
                current?.executor_reboot_required === true ? E('p', { 'role': 'alert' },
                    _('Ianus could not verify the remaining network rules. Restart OpenWrt to restore Ianus.')) : null,
                saved ? button(enabled ? _('Turn off VPN') : _('Turn on VPN'),
                    () => submit(enabled ? 'off' : 'enable', {}), { disabled: !canWrite(), style: 'apply' }) : null,
                ' ', button(pending ? _('Please wait…') : _('Refresh status'), refresh, { disabled: pending })
            ].filter(child => child != null));
        }

        function connectionDetails(snapshot) {
            const profileName = id => {
                const profile = snapshot.profiles.find(item => item.profile_id === id);
                return profile ? displayName(profile) : _('Unconfirmed');
            };
            const values = [
                field(_('WAN'), wanStatus(snapshot.wan)),
                field(_('DNS policy'), dnsStatus(snapshot.dns_mode)),
                field(_('WAN DNS confirmed'), confirmation(snapshot.wan_dns_confirmed)),
                field(_('VPN setting'), snapshot.registry_confirmed === true && typeof snapshot.vpn_enabled === 'boolean' ?
                    (snapshot.vpn_enabled ? _('On') : _('Off')) : _('Unconfirmed')),
                field(_('Requested profile'), snapshot.target ? profileName(snapshot.target) : _('None')),
                field(_('Active profile'), profileName(snapshot.active_profile)),
                field(_('Active revision'), snapshot.active_revision ?? _('Unconfirmed')),
                field(_('Application'), application(snapshot.awg_application)),
                field(_('Last confirmed NTP sync'), ntpHistory(snapshot.ntp_history))
            ];
            if (typeof snapshot.direct_dns_public_fallback === 'boolean')
                values.push(field(_('Public DNS reserve in direct mode'),
                    snapshot.direct_dns_public_fallback ? _('On') : _('Off')));
            if (snapshot.global_direct === true)
                values.push(field(_('Routing'), _('Temporary direct routing')));
            const fallback = snapshot.global_direct_history;
            const began = +fallback?.started_ms;
            const returned = +fallback?.returned_ms;
            if (Number.isSafeInteger(began) && began > 0) {
                values.push(field(_('Last temporary direct routing start'),
                    _('%d s after boot').format(Math.floor(began / 1000))));
                if (Number.isSafeInteger(returned) && returned >= began)
                    values.push(field(_('Returned to AWG'), _('%s after %d s').format(profileName(fallback.profile),
                        Math.floor((returned - began) / 1000))));
            }
            const recovery = snapshot.recovery;
            const phase = recoveryPhase(recovery);
            if (phase)
                values.push(field(_('Automatic recovery'), phase),
                    field(_('Profile being recovered'), profileName(recovery.preferred_profile)),
                    field(_('Recovery target'), profileName(recovery.target_profile)),
                    field(_('Recovery outcome'), application(recovery.outcome)));
            return E('details', { 'data-ianus-disclosure': 'status-details', 'class': 'cbi-section',
                'style': 'overflow-wrap: anywhere' }, [
                E('summary', {}, confirmedRead ? _('Connection details') : _('Last confirmed status')),
                E('dl', {}, values.flat())
            ]);
        }

        function paint() {
            const disclosureSelector = 'details[data-ianus-disclosure]';
            const expanded = new Set(Array.from(body.querySelectorAll(disclosureSelector + '[open]'),
                element => element.dataset.ianusDisclosure));
            dom.content(summary, connectionSection(confirmedRead ? state : null));
            if (!state)
                return;
            const details = connectionDetails(state);
            dom.content(body, [
                !confirmedRead ? E('p', {}, _('Profiles and network policy are from the last successful status read.')) : null,
                !confirmedRead ? details : null,
                profilesSection(state), networkSection(state),
                ru || ruReadIssue ? ruSection(ru) : null,
                confirmedRead ? details : null,
                operationSection(state)
            ].filter(child => child != null));
            for (const element of body.querySelectorAll(disclosureSelector))
                element.open = expanded.has(element.dataset.ianusDisclosure);
        }

        paint();
        if (state)
            void readRuInfo().then(paint);
        return E('div', {}, [E('h2', {}, _('Ianus')), summary, feedback, body, eventSection()]);
    }
});
