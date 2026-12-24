{#
 # CMDdy page under Services. Installed by the cmddy package.
 #}
<script>
    $(document).ready(function () {
        function refresh() {
            ajaxGet('/api/cmddy/service/status', {}, function (data) {
                const running = data.status === 'running';
                $('#cmddy-status').text(running ? '{{ lang._("Running") }}' : '{{ lang._("Stopped") }}')
                    .removeClass('label-success label-danger').addClass(running ? 'label-success' : 'label-danger');
                $('#cmddy-message').text(data.message || '');
                $('#cmddy-start').toggle(!running);
                $('#cmddy-stop, #cmddy-restart').toggle(running);
            });
        }
        ['start', 'stop', 'restart'].forEach(function (a) {
            $('#cmddy-' + a).click(function () {
                $(this).prop('disabled', true);
                ajaxCall('/api/cmddy/service/' + a, {}, function () {
                    $('#cmddy-' + a).prop('disabled', false);
                    setTimeout(refresh, 1500);
                });
            });
        });
        const url = '{{ cmddyHTTPS ? "https" : "http" }}://' + window.location.hostname + ':{{ cmddyPort }}/';
        $('#cmddy-open').attr('href', url);
        $('#cmddy-url').text(url);
        refresh();
        setInterval(refresh, 10000);

        // Status dashboard from CMDdy's Statistics API (global, not per host).
        function esc(v) { return $('<div>').text(v === undefined || v === null ? '' : String(v)).html(); }
        function dur(sec) {
            if (!sec && sec !== 0) return '-';
            const d = Math.floor(sec / 86400), h = Math.floor(sec % 86400 / 3600), m = Math.floor(sec % 3600 / 60);
            return d ? d + 'd ' + h + 'h' : (h ? h + 'h ' + m + 'm' : m + 'm');
        }
        function num(v) { return v === undefined || v === null ? '-' : Number(v).toLocaleString(); }
        function bytes(v) {
            if (v === undefined || v === null) return '-';
            const u = ['B', 'KB', 'MB', 'GB', 'TB']; let i = 0; v = Number(v);
            while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
            return v.toFixed(i ? 1 : 0) + ' ' + u[i];
        }
        function tile(title, value, sub, cls) {
            return '<div class="col-xs-12 col-sm-6 col-md-3"><div class="panel panel-default"><div class="panel-body">' +
                '<div class="text-muted">' + esc(title) + '</div>' +
                '<h3 style="margin:4px 0" class="' + (cls || '') + '">' + esc(value) + '</h3>' +
                '<div class="text-muted small">' + sub + '</div></div></div></div>';
        }
        function renderStats(data) {
            $('#cmddy-stats-setup').toggle(!data.configured);
            $('#cmddy-stats-change').toggle(!!data.configured);
            if (!data.configured) { $('#cmddy-stats').html(''); $('#cmddy-stats-error').hide(); return; }
            if (data.error) { $('#cmddy-stats-error').text(data.error).show(); return; }
            $('#cmddy-stats-error').hide();
            const g = (data.stats && data.stats.global) || {};
            const c = g.caddy || {}, hl = g.health || {}, tr = g.traffic || {}, th = g.threats || {},
                ce = g.certificates || {}, tu = g.tunnel || {}, rq = g.requests || {};
            let html = '';
            if (g.caddy) html += tile('{{ lang._("Caddy") }}', c.running ? '{{ lang._("Running") }}' : '{{ lang._("Stopped") }}',
                (c.running ? '{{ lang._("Uptime") }} ' + dur(c.uptime_sec) : '') + (c.pending_changes ? ' · <span class="text-warning">{{ lang._("Changes waiting to apply") }}</span>' : ''),
                c.running ? 'text-success' : 'text-danger');
            if (g.caddy) html += tile('{{ lang._("Hosts") }}', num(c.hosts_total), num(c.hosts_enabled) + ' {{ lang._("enabled") }} · ' + num(c.pending_hosts) + ' {{ lang._("pending") }}');
            if (g.health) html += tile('{{ lang._("Failing health checks") }}', num(hl.down),
                num(hl.up) + ' {{ lang._("up") }} · ' + num(hl.unknown) + ' {{ lang._("unknown") }}' + (hl.down ? '<br>' + esc((hl.down_hosts || []).join(', ')) : ''),
                hl.down ? 'text-danger' : 'text-success');
            if (g.tunnel) html += tile('{{ lang._("SSH tunnel") }}', tu.enabled ? (tu.state || '-') : '{{ lang._("Off") }}',
                tu.enabled ? ('{{ lang._("Uptime") }} ' + dur(tu.uptime_sec) + ' · ' + num(tu.open_connections) + ' {{ lang._("open connections") }}' +
                    (tu.probe_avg_ms ? ' · ' + tu.probe_avg_ms + ' ms' : '') + (tu.last_error ? '<br><span class="text-danger">' + esc(tu.last_error) + '</span>' : '')) : '',
                !tu.enabled ? '' : (tu.state === 'connected' ? 'text-success' : 'text-warning'));
            if (g.traffic && !tr.error) html += tile('{{ lang._("Requests") }}', num(tr.total_requests),
                num(tr.active_connections) + ' {{ lang._("active connections") }} · ' + bytes(tr.bytes_total));
            if (g.requests && rq.total !== undefined) html += tile('{{ lang._("Requests (24 h)") }}', num(rq.total), num((rq.client_errors || 0) + (rq.server_errors || 0)) + ' {{ lang._("errors") }}');
            if (g.threats) html += tile('{{ lang._("Threat blocking") }}', th.engine_enabled ? num(th.active_bans) + ' {{ lang._("bans") }}' : '{{ lang._("Off") }}',
                th.engine_enabled ? num(th.bans_last_24h) + ' {{ lang._("in 24 h") }} · ' + num(th.blocked_requests) + ' {{ lang._("blocked requests") }}' : '');
            if (g.certificates && !ce.error) html += tile('{{ lang._("Certificates") }}', num(ce.total),
                num(ce.expiring) + ' {{ lang._("expiring") }} · ' + num(ce.expired) + ' {{ lang._("expired") }}' +
                (ce.next_expiry_days !== undefined ? '<br>{{ lang._("Next renewal in") }} ' + num(ce.next_expiry_days) + ' {{ lang._("days") }}' : ''),
                ce.expired ? 'text-danger' : (ce.expiring ? 'text-warning' : ''));
            $('#cmddy-stats').html(html);
            $('#cmddy-stats-time').text(new Date().toLocaleTimeString());
        }
        function refreshStats() { ajaxGet('/api/cmddy/stats/dashboard', {}, renderStats); }
        $('#cmddy-stats-save').click(function () {
            ajaxCall('/api/cmddy/stats/token', { token: $('#cmddy-stats-token').val() }, function (r) {
                if (r.result !== 'ok') { $('#cmddy-stats-error').text(r.message || 'Failed').show(); return; }
                $('#cmddy-stats-token').val('');
                refreshStats();
            });
        });
        $('#cmddy-stats-change').click(function () { $('#cmddy-stats-setup').toggle(); });
        refreshStats();
        setInterval(refreshStats, 15000);

        // Web ports: Caddy on 80 and 443, the web GUI on a port of its own.
        let webports = {}, switching = null;
        function guiUrl(port) {
            const normal = (location.protocol === 'https:' ? '443' : '80') === String(port);
            return location.protocol + '//' + location.hostname + (normal ? '' : ':' + port) + '/ui/cmddy/';
        }
        function showWebports(data) {
            webports = data;
            $('#cmddy-ports-state').text(data.active ? '{{ lang._("On") }}' : '{{ lang._("Off") }}')
                .removeClass('label-success label-default').addClass(data.active ? 'label-success' : 'label-default');
            $('#cmddy-ports-on').text(data.active ? '{{ lang._("Apply Changes") }}' : '{{ lang._("Use Ports 80 and 443") }}');
            $('#cmddy-ports-off').toggle(!!data.active);
            const busy = data.state === 'running' || switching !== null;
            $('#cmddy-ports-on, #cmddy-ports-off').prop('disabled', busy);
            if (switching === null) {
                $('#cmddy-ports-result').toggle(!!data.message).text(data.message || '')
                    .removeClass('alert-info alert-danger alert-success')
                    .addClass(data.state === 'failed' ? 'alert-danger' : (data.state === 'ok' ? 'alert-success' : 'alert-info'));
            }
        }
        function refreshWebports() {
            ajaxGet('/api/cmddy/webports/status', {}, function (data, status) {
                if (status !== 'success' || !data) { return; }
                // The switch ended (or was undone) and this address still answers.
                if (switching !== null && data.state !== 'running' && data.time >= switching) { switching = null; }
                showWebports(data);
            });
        }
        function switchPorts(action, port) {
            // The firewall's clock, from the last status, decides which result is the new one.
            switching = (webports.time || 0) + 1;
            $('#cmddy-ports-result').show().removeClass('alert-danger alert-success').addClass('alert-info')
                .text('{{ lang._("Switching. The web GUI and CMDdy restart, which takes up to two minutes. If it fails, everything is put back.") }} ')
                .append(port ? $('<a>').attr('href', guiUrl(port)).text('{{ lang._("Open the web GUI at its new address") }}') : '');
            $('#cmddy-ports-on, #cmddy-ports-off').prop('disabled', true);
            ajaxCall('/api/cmddy/webports/' + action, {}, function (data, status) {
                if (status !== 'success' || data.result !== 'ok') {
                    switching = null;
                    refreshWebports();
                }
            });
        }
        mapDataToFormUI({'frm_webports': '/api/cmddy/webports/get'}).done(function () {
            formatTokenizersUI();
            $('.selectpicker').selectpicker('refresh');
        });
        $('#cmddy-ports-on').click(function () {
            const port = $('#webports\\.gui_port').val();
            BootstrapDialog.confirm({
                title: '{{ lang._("Move the web GUI?") }}',
                message: $('<div>').append($('<p>').text('{{ lang._("The OPNsense web GUI moves to this address. Note it down, it also works when CMDdy is stopped:") }}'),
                    $('<p>').append($('<code>').text(guiUrl(port).replace('/ui/cmddy/', '/'))),
                    $('<p>').text('{{ lang._("Caddy then uses ports 80 and 443. Connections to the web GUI and to your sites are interrupted for a moment.") }}')),
                btnOKLabel: '{{ lang._("Move") }}',
                callback: function (ok) {
                    if (!ok) { return; }
                    saveFormToEndpoint('/api/cmddy/webports/set', 'frm_webports', function () {
                        switchPorts('on', String(port) === (location.port || '') ? '' : port);
                    });
                }
            });
        });
        $('#cmddy-ports-off').click(function () {
            BootstrapDialog.confirm({
                title: '{{ lang._("Move the web GUI back?") }}',
                message: '{{ lang._("The web GUI returns to its old port and Caddy to the ports set in CMDdy. Sites need port forwards again.") }}',
                btnOKLabel: '{{ lang._("Move Back") }}',
                callback: function (ok) { if (ok) { switchPorts('off', webports.before_port); } }
            });
        });
        refreshWebports();
        setInterval(refreshWebports, 5000);
    });
</script>

<div class="content-box" style="padding: 1em;">
    <h2>CMDdy <span id="cmddy-status" class="label label-default">…</span></h2>
    <p>{{ lang._('CMDdy runs and configures Caddy: hosts, certificates, access control, statistics and logs are managed in its own web interface.') }}</p>
    <p>
        <a id="cmddy-open" class="btn btn-primary" target="_blank" rel="noopener"><i class="fa fa-external-link fa-fw"></i> {{ lang._('Open CMDdy') }}</a>
        <button id="cmddy-start" class="btn btn-default" style="display:none"><i class="fa fa-play fa-fw"></i> {{ lang._('Start') }}</button>
        <button id="cmddy-restart" class="btn btn-default" style="display:none"><i class="fa fa-repeat fa-fw"></i> {{ lang._('Restart') }}</button>
        <button id="cmddy-stop" class="btn btn-default" style="display:none"><i class="fa fa-stop fa-fw"></i> {{ lang._('Stop') }}</button>
    </p>
    <p class="text-muted"><code id="cmddy-url"></code> · <span id="cmddy-message"></span></p>
    <hr>
    <h3>{{ lang._('Status') }} <small id="cmddy-stats-time"></small>
        <button id="cmddy-stats-change" class="btn btn-xs btn-default" style="display:none">{{ lang._('API token') }}</button></h3>
    <div id="cmddy-stats-setup" style="display:none">
        <p>{{ lang._('Turn on the Statistics API in CMDdy (Settings > Statistics API), then paste its token here. The token is stored on this firewall, readable by root only. Leave it empty and save to remove it.') }}</p>
        <div class="form-inline" style="margin-bottom:1em">
            <input id="cmddy-stats-token" type="password" class="form-control" autocomplete="off" placeholder="cmddy_..." style="min-width:24em">
            <button id="cmddy-stats-save" class="btn btn-primary">{{ lang._('Save') }}</button>
        </div>
    </div>
    <div id="cmddy-stats-error" class="alert alert-warning" style="display:none"></div>
    <div id="cmddy-stats" class="row"></div>
    <hr>
    <h3>{{ lang._('Web Ports') }} <span id="cmddy-ports-state" class="label label-default">…</span></h3>
    <p>{{ lang._('Lets Caddy use ports 80 and 443 directly, without port forwards. The OPNsense web GUI moves to another port, and still opens at the LAN address of this firewall without a port. The internet can never reach it that way.') }}</p>
    <div id="cmddy-ports-result" class="alert alert-info" style="display:none"></div>
    {{ partial("layout_partials/base_form", ['fields': formWebports, 'id': 'frm_webports']) }}
    <p>
        <button id="cmddy-ports-on" class="btn btn-primary">{{ lang._('Use Ports 80 and 443') }}</button>
        <button id="cmddy-ports-off" class="btn btn-default" style="display:none">{{ lang._('Move Back') }}</button>
    </p>
    <hr>
    <ul>
        <li>{{ lang._('Allow TCP %s from your LAN only (Firewall > Rules > LAN).')|format(cmddyPort) }}</li>
        <li>{{ lang._('While Web Ports is off, Caddy listens on ports 10080 (HTTP) and 10443 (HTTPS). To publish sites then, forward WAN 80 and 443 to 127.0.0.1 ports 10080 and 10443 (Firewall > NAT > Port Forward).') }}</li>
        <li>{{ lang._('Config: /usr/local/etc/cmddy/config.yaml. Data: /var/db/cmddy. Log: /var/log/cmddy/cmddy.log.') }}</li>
        <li>{{ lang._('Turn on Services > Monit to have CMDdy restarted if it stops answering.') }}</li>
    </ul>
</div>
