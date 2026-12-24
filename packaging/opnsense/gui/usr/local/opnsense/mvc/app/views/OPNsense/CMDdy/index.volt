{#
 # CMDdy page under Services. Installed by the cmddy package.
 #
 # Only OPNsense's own classes and stylesheets are used, so the page follows the active theme.
 #}

<link rel="stylesheet" type="text/css" href="{{ cache_safe(theme_file_or_default('/css/dns-overview.css', ui_theme|default('opnsense'))) }}"/>

<script>
    $(document).ready(function () {
        const url = '{{ cmddyHTTPS ? "https" : "http" }}://' + window.location.hostname + ':{{ cmddyPort }}/';
        $('#cmddy-open').attr('href', url);
        $('#cmddy-url').attr('href', url).text(url);

        function num(v) { return Number(v || 0).toLocaleString(); }
        function bytes(v) {
            const u = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
            let i = 0;
            for (v = Number(v || 0); v >= 1000 && i < u.length - 1; i++) { v /= 1000; }
            return v.toFixed(i ? 1 : 0) + ' ' + u[i];
        }
        function dur(sec) {
            const d = Math.floor(sec / 86400), h = Math.floor(sec % 86400 / 3600), m = Math.floor(sec % 3600 / 60);
            return d ? d + 'd ' + h + 'h' : (h ? h + 'h ' + m + 'm' : m + 'm');
        }
        // A message in the page's own text colour: some themes' alert boxes are hard to read.
        function note(id, kind, text) {
            const icon = {ok: 'fa-check-circle text-success', failed: 'fa-times-circle text-danger', warning: 'fa-exclamation-triangle text-warning'}[kind] || 'fa-info-circle text-info';
            return $('#' + id).toggle(!!text).empty().append($('<i class="fa fa-fw" aria-hidden="true"></i>').addClass(icon), ' ', $('<strong>').text(text || ''));
        }
        // A tile at the top: its value, the line below it and the colour class of its icon.
        function tile(id, value, sub, cls) {
            $('#' + id + ' .stats-counter-text').text(value);
            $('#' + id + ' .stats-inner-text').text(sub);
            $('#' + id + ' .large-icon').removeClass('text-success text-danger text-warning text-info text-muted').addClass(cls);
        }
        function row(id, show, value, cls) {
            $('#' + id).toggle(!!show).find('td:last').text(value).removeClass('text-danger text-warning').addClass(cls || '');
        }
        let wasRunning = null;
        function renderStats(data) {
            const s = data.stats || {}, c = s.caddy || {}, hl = s.health || {}, tr = s.traffic || {}, th = s.threats || {},
                ce = s.certificates || {}, tu = s.tunnel || {}, rq = s.requests || {};
            const running = '{{ lang._("Running") }}', stopped = '{{ lang._("Stopped") }}', known = !!data.stats;
            if (wasRunning !== data.running) {
                wasRunning = data.running;
                updateServiceControlUI('cmddy');
            }
            tile('tile-cmddy', data.running ? running : stopped, 'CMDdy', data.running ? 'text-success' : 'text-danger');
            tile('tile-caddy', !data.running || c.running === false ? stopped : (known ? running : '-'), 'Caddy',
                !data.running || c.running === false ? 'text-danger' : (known ? 'text-success' : 'text-muted'));
            tile('tile-hosts', known ? num(c.hosts_total) : '-',
                '{{ lang._("Hosts") }}' + (hl.down ? ', ' + num(hl.down) + ' {{ lang._("failed") }}' : ''),
                hl.down ? 'text-danger' : (known ? 'text-info' : 'text-muted'));
            tile('tile-bans', !known ? '-' : (th.engine_enabled ? num(th.active_bans) : '{{ lang._("Off") }}'),
                '{{ lang._("Fail2ban blocks") }}', th.engine_enabled ? 'text-info' : 'text-muted');

            note('cmddy-stats-error', 'warning', data.error);
            needCaddy(data);
            $('#cmddy-details').toggle(known);
            row('row-caddy', true, (c.running ? '{{ lang._("Up for") }} ' + dur(c.uptime_sec) : stopped) +
                (c.pending_changes ? ', {{ lang._("changes waiting to apply") }}' : ''), c.running ? (c.pending_changes ? 'text-warning' : '') : 'text-danger');
            row('row-hosts', true, num(c.hosts_total) + ' (' + num(c.hosts_enabled) + ' {{ lang._("enabled") }})');
            row('row-health', true, num(hl.up) + ' {{ lang._("up") }}, ' + num(hl.down) + ' {{ lang._("down") }}' +
                (hl.down ? ': ' + (hl.down_hosts || []).join(', ') : ''), hl.down ? 'text-danger' : '');
            row('row-traffic', tr.bytes_total !== undefined, bytes(tr.bytes_total) + ' (' + bytes(tr.bytes_in) + ' {{ lang._("received") }}, ' +
                bytes(tr.bytes_out) + ' {{ lang._("sent") }})');
            row('row-requests', rq.total !== undefined, num(rq.total) + ' (' + num(rq.server_errors) + ' {{ lang._("server errors") }})');
            row('row-bans', true, th.engine_enabled ? num(th.active_bans) + ' {{ lang._("active") }}, ' + num(th.bans_last_24h) + ' {{ lang._("in 24 h") }}'
                : '{{ lang._("Off") }}');
            row('row-certs', ce.total !== undefined, num(ce.total) + ' (' + num(ce.expiring) + ' {{ lang._("expiring") }}, ' +
                num(ce.expired) + ' {{ lang._("expired") }})', ce.expired ? 'text-danger' : (ce.expiring ? 'text-warning' : ''));
            row('row-tunnel', tu.enabled, (tu.state || '') + (tu.last_error ? ': ' + tu.last_error : ''), tu.state === 'connected' ? '' : 'text-warning');
        }
        function refreshStats() {
            ajaxGet('/api/cmddy/stats/dashboard', {}, function (data, status) {
                if (status === 'success' && data) { renderStats(data); }
            });
        }
        refreshStats();
        setInterval(refreshStats, 10000);

        // Web ports: Caddy on 80 and 443, the web GUI on a port of its own.
        let webports = {}, switching = null;
        // Without a Caddy that works nothing would answer on the ports. null = not known yet.
        let caddyProblem = null;
        function needCaddy(data) {
            if (switching !== null || (data.running && !data.stats)) { return; }
            caddyProblem = data.running ? data.caddy_problem || '' : '{{ lang._("CMDdy is not running.") }}';
            note('cmddy-ports-caddy-text', 'warning', data.running ? '{{ lang._("CMDdy has no working Caddy yet. Download or build one in CMDdy to turn this on.") }}'
                : '{{ lang._("Start CMDdy to turn this on.") }}');
            $('#cmddy-ports-caddy small').text(data.running ? caddyProblem : '');
            $('#cmddy-ports-caddy a').toggle(!!data.running);
            if (webports.state !== undefined) { showWebports(webports); }
        }
        $('#cmddy-get-caddy').attr('href', url + '#/settings/caddy');
        $('#cmddy-build-caddy').attr('href', url + '#/build');
        function guiUrl(port) {
            // This page may be open through Caddy, which is HTTPS whatever the web GUI itself uses.
            const scheme = webports.gui_scheme || location.protocol.slice(0, -1);
            const normal = (scheme === 'https' ? '443' : '80') === String(port);
            return scheme + '://' + location.hostname + (normal ? '' : ':' + port) + '/ui/cmddy/';
        }
        function showWebports(data) {
            webports = data;
            $('#cmddy-ports-state').text(data.active ? '{{ lang._("On") }}' : '{{ lang._("Off") }}')
                .removeClass('label-success label-default').addClass(data.active ? 'label-success' : 'label-default');
            $('#cmddy-ports-on').text(data.active ? '{{ lang._("Apply Changes") }}' : '{{ lang._("Use Ports 80 and 443") }}');
            $('#cmddy-ports-off').toggle(!!data.active);
            // A web GUI on another port than 80 and 443 stays where it is.
            $('[id="row_webports.gui_port"]').toggle(!!data.move_gui);
            $('#cmddy-ports-gui').toggle(!data.move_gui).find('b').text(data.gui_port || '');
            const busy = data.state === 'running' || switching !== null;
            $('#cmddy-ports-off').prop('disabled', busy);
            $('#cmddy-ports-on').prop('disabled', busy || (!data.active && caddyProblem !== ''));
            $('#cmddy-ports-caddy').toggle(!data.active && !!caddyProblem);
            if (switching === null) {
                note('cmddy-ports-result', data.state, data.message);
            }
        }
        function refreshWebports() {
            ajaxGet('/api/cmddy/webports/status', {}, function (data, status) {
                if (status !== 'success' || !data) { return; }
                // The switch ended (or was undone) and this address still answers.
                if (switching !== null && data.state !== 'running' && data.time >= switching) { switching = null; }
                showWebports(data);
                fillTailscale();
            });
        }
        // Tailscale runs here and no settings were applied since: fill in what it needs, once.
        let formReady = false, tailscaleDone = false;
        function fillTailscale() {
            const networks = webports.tailscale || [];
            if (!formReady || tailscaleDone || !networks.length) { return; }
            tailscaleDone = true;
            const field = $('#webports\\.vpn_networks'), lan = $('#webports\\.vpn_lan'), have = field.val() || [];
            // A smaller part of Tailscale's range that was entered by hand is enough.
            const missing = networks.filter(function (n) {
                const start = n.includes(':') ? /^fd7a:115c:a1e0:/i : /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./;
                return !have.some(function (h) { return start.test(h); });
            });
            if (!missing.length && lan.is(':checked')) { return; }
            missing.forEach(function (n) { field.tokenize2().trigger('tokenize:tokens:add', [n, n, true]); });
            lan.prop('checked', true);
            note('cmddy-ports-tailscale', 'info', webports.active ? '{{ lang._("Tailscale is running here, so its settings are filled in below. Press Apply Changes to use them.") }}'
                : '{{ lang._("Tailscale is running here, so its settings are filled in below. They are used once you turn this on.") }}');
        }
        function switchPorts(action, port) {
            $('#cmddy-ports-tailscale').hide();
            // The firewall's clock, from the last status, decides which result is the new one.
            switching = (webports.time || 0) + 1;
            note('cmddy-ports-result', 'running', '{{ lang._("Switching. The web GUI and CMDdy restart, which takes up to two minutes. If it fails, everything is put back.") }}')
                .append(' ', port ? $('<a>').attr('href', guiUrl(port)).text('{{ lang._("Open the web GUI at its new address") }}') : '');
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
            showVpn();
            formReady = true;
            fillTailscale();
        });
        // Who may see the web GUI on 443 only matters while it is shown there.
        function showVpn() { $('[id="row_webports.vpn_networks"], [id="row_webports.vpn_lan"]').toggle($('#webports\\.show_gui').is(':checked')); }
        $('#webports\\.show_gui').change(showVpn);
        $('#cmddy-ports-on').click(function () {
            const move = !!webports.move_gui, port = move ? $('#webports\\.gui_port').val() : webports.gui_port;
            BootstrapDialog.confirm({
                title: move ? '{{ lang._("Move the web GUI?") }}' : '{{ lang._("Use Ports 80 and 443?") }}',
                message: $('<div>').append(!move ? '' : $('<p>').text('{{ lang._("The OPNsense web GUI moves to this address. Note it down, it also works when CMDdy is stopped:") }}'),
                    !move ? '' : $('<p>').append($('<code>').text(guiUrl(port).replace('/ui/cmddy/', '/'))),
                    $('#webports\\.show_gui').is(':checked') ? '' : $('<p>').text('{{ lang._("Opening the firewall by its IP address without a port no longer shows the web GUI.") }}'),
                    $('<p>').text('{{ lang._("Caddy then uses ports 80 and 443. Connections to the web GUI and to your sites are interrupted for a moment.") }}')),
                btnOKLabel: move ? '{{ lang._("Move") }}' : '{{ lang._("Continue") }}',
                callback: function (ok) {
                    if (!ok) { return; }
                    saveFormToEndpoint('/api/cmddy/webports/set', 'frm_webports', function () {
                        switchPorts('on', String(port) === (location.port || '') ? '' : port);
                    });
                }
            });
        });
        $('#cmddy-ports-off').click(function () {
            const back = ['80', '443'].includes(webports.before_port);
            BootstrapDialog.confirm({
                title: '{{ lang._("Stop using ports 80 and 443?") }}',
                message: (back ? '{{ lang._("The web GUI returns to its old port.") }} ' : '') +
                    '{{ lang._("Caddy returns to the ports set in CMDdy. Sites need port forwards again.") }}',
                btnOKLabel: '{{ lang._("Continue") }}',
                callback: function (ok) { if (ok) { switchPorts('off', back ? webports.before_port : ''); } }
            });
        });
        refreshWebports();
        setInterval(refreshWebports, 5000);

        // Local DNS: whether CMDdy has this firewall's DNS services, and a button to add them.
        $('#cmddy-dns-open').attr('href', url + '#/dns/localdns');
        let dnsBusy = false;
        function showDns(data) {
            note('cmddy-dns-error', 'warning', data.error);
            ['dnsmasq', 'unbound'].forEach(function (name) {
                const s = (data.services || {})[name], row = $('#dns-' + name);
                let text = '-', cls = 'label-default';
                if (s) {
                    if (s.broken) { text = '{{ lang._("Needs a new key") }}'; cls = 'label-warning'; }
                    else if (!s.present) { text = '{{ lang._("Not added") }}'; }
                    else if (!s.enabled) { text = '{{ lang._("Added, turned off") }}'; cls = 'label-info'; }
                    else { text = s.last_error ? '{{ lang._("On, last sync failed") }}' : '{{ lang._("On") }}'; cls = s.last_error ? 'label-danger' : 'label-success'; }
                }
                row.find('.label').removeClass('label-default label-info label-success label-warning label-danger').addClass(cls).text(text);
                row.find('small').text(s && s.enabled && s.last_error ? s.last_error : '');
                row.find('button').toggle(!!s && (!s.present || !!s.broken)).prop('disabled', dnsBusy)
                    .text(s && s.broken ? '{{ lang._("Renew Key") }}' : '{{ lang._("Add to CMDdy") }}');
            });
        }
        function refreshDns() {
            ajaxGet('/api/cmddy/localdns/status', {}, function (data, status) {
                if (status === 'success' && data && !dnsBusy) { showDns(data); }
            });
        }
        $('#localdns button').click(function () {
            const service = $(this).data('service');
            dnsBusy = true;
            $('#localdns button').prop('disabled', true);
            ajaxCall('/api/cmddy/localdns/add/' + service, {}, function (data, status) {
                dnsBusy = false;
                if (status === 'success' && data.result === 'ok') { refreshDns(); return; }
                $('#localdns button').prop('disabled', false);
                note('cmddy-dns-error', 'warning', (data && data.error) || '{{ lang._("CMDdy could not add it.") }}');
            });
        });
        $('a[href="#localdns"]').on('shown.bs.tab', refreshDns);
    });
</script>

<div class="content-box __mb" style="padding: 15px 15px 0 15px;">
    <div class="row">
        <div class="col-xs-12 col-sm-6 col-lg-3 __mb" id="tile-cmddy">
            <div class="stats-element">
                <div class="stats-icon"><i class="large-icon fa fa-server text-muted" aria-hidden="true"></i></div>
                <div class="stats-text">
                    <h2 class="stats-counter-text">-</h2>
                    <p class="stats-inner-text">CMDdy</p>
                </div>
            </div>
        </div>
        <div class="col-xs-12 col-sm-6 col-lg-3 __mb" id="tile-caddy">
            <div class="stats-element">
                <div class="stats-icon"><i class="large-icon fa fa-globe text-muted" aria-hidden="true"></i></div>
                <div class="stats-text">
                    <h2 class="stats-counter-text">-</h2>
                    <p class="stats-inner-text">Caddy</p>
                </div>
            </div>
        </div>
        <div class="col-xs-12 col-sm-6 col-lg-3 __mb" id="tile-hosts">
            <div class="stats-element">
                <div class="stats-icon"><i class="large-icon fa fa-sitemap text-muted" aria-hidden="true"></i></div>
                <div class="stats-text">
                    <h2 class="stats-counter-text">-</h2>
                    <p class="stats-inner-text">{{ lang._('Hosts') }}</p>
                </div>
            </div>
        </div>
        <div class="col-xs-12 col-sm-6 col-lg-3 __mb" id="tile-bans">
            <div class="stats-element">
                <div class="stats-icon"><i class="large-icon fa fa-ban text-muted" aria-hidden="true"></i></div>
                <div class="stats-text">
                    <h2 class="stats-counter-text">-</h2>
                    <p class="stats-inner-text">{{ lang._('Fail2ban blocks') }}</p>
                </div>
            </div>
        </div>
    </div>
    <p id="cmddy-stats-error" style="display:none"></p>
</div>

<ul class="nav nav-tabs" data-tabs="tabs" id="maintabs">
    <li class="active"><a data-toggle="tab" href="#overview">{{ lang._('Overview') }}</a></li>
    <li><a data-toggle="tab" href="#webports">{{ lang._('Web Ports') }} <span id="cmddy-ports-state" class="label label-default">…</span></a></li>
    <li><a data-toggle="tab" href="#localdns">{{ lang._('Local DNS') }}</a></li>
</ul>
<div class="tab-content content-box" style="padding: 10px;">
    <div id="overview" class="tab-pane fade in active">
        <p>{{ lang._('CMDdy runs and configures Caddy. Hosts, certificates, access control, statistics and logs are managed in its own web interface.') }}</p>
        <p><a id="cmddy-open" class="btn btn-primary" target="_blank" rel="noopener"><i class="fa fa-external-link fa-fw"></i> {{ lang._('Open CMDdy') }}</a></p>
        <table class="table table-striped table-condensed" id="cmddy-details" style="display:none">
            <colgroup><col style="width: 30%"/><col/></colgroup>
            <thead><tr><th colspan="2">{{ lang._('Statistics') }}</th></tr></thead>
            <tbody>
                <tr id="row-caddy"><td>{{ lang._('Caddy') }}</td><td></td></tr>
                <tr id="row-hosts"><td>{{ lang._('Hosts') }}</td><td></td></tr>
                <tr id="row-health"><td>{{ lang._('Health Checks') }}</td><td></td></tr>
                <tr id="row-traffic"><td>{{ lang._('Bandwidth Since Caddy Started') }}</td><td></td></tr>
                <tr id="row-requests"><td>{{ lang._('Requests (24 h)') }}</td><td></td></tr>
                <tr id="row-bans"><td>{{ lang._('Fail2ban Blocks') }}</td><td></td></tr>
                <tr id="row-certs"><td>{{ lang._('Certificates') }}</td><td></td></tr>
                <tr id="row-tunnel"><td>{{ lang._('Tunnel') }}</td><td></td></tr>
            </tbody>
        </table>
        <table class="table table-striped table-condensed">
            <colgroup><col style="width: 30%"/><col/></colgroup>
            <thead><tr><th colspan="2">{{ lang._('Setup') }}</th></tr></thead>
            <tbody>
                <tr><td>{{ lang._('Web Interface') }}</td><td><a id="cmddy-url" target="_blank" rel="noopener"></a><br/>
                    <small>{{ lang._('Allow TCP %s from your LAN only (Firewall > Rules > LAN).')|format(cmddyPort) }}</small></td></tr>
                <tr><td>{{ lang._('Config') }}</td><td>/usr/local/etc/cmddy/config.yaml</td></tr>
                <tr><td>{{ lang._('Data') }}</td><td>/var/db/cmddy</td></tr>
                <tr><td>{{ lang._('Log') }}</td><td>/var/log/cmddy/cmddy.log</td></tr>
                <tr><td>{{ lang._('Monitoring') }}</td><td>{{ lang._('Turn on Services > Monit to have CMDdy restarted if it stops answering.') }}</td></tr>
            </tbody>
        </table>
    </div>
    <div id="webports" class="tab-pane fade in">
        <p>{{ lang._('Lets Caddy use ports 80 and 443 directly, without port forwards. The OPNsense web GUI moves to another port if it is on one of them, and can still open at the LAN address of this firewall without a port. The internet can never reach it that way.') }}</p>
        <p>{{ lang._('While this is off, Caddy listens on ports 10080 (HTTP) and 10443 (HTTPS). To publish sites then, forward WAN 80 and 443 to 127.0.0.1 ports 10080 and 10443 (Firewall > NAT > Port Forward).') }}</p>
        <p id="cmddy-ports-gui" style="display:none">{{ lang._('The web GUI does not need to move. Its port (System > Settings > Administration):') }} <b></b></p>
        <div id="cmddy-ports-caddy" style="display:none">
            <p id="cmddy-ports-caddy-text"></p>
            <p><small></small></p>
            <p><a id="cmddy-get-caddy" class="btn btn-primary" target="_blank" rel="noopener"><i class="fa fa-download fa-fw"></i> {{ lang._('Download Caddy in CMDdy') }}</a>
                <a id="cmddy-build-caddy" class="btn btn-default" target="_blank" rel="noopener"><i class="fa fa-wrench fa-fw"></i> {{ lang._('Build Caddy in CMDdy') }}</a></p>
        </div>
        <p id="cmddy-ports-result" style="display:none"></p>
        <p id="cmddy-ports-tailscale" style="display:none"></p>
        {{ partial("layout_partials/base_form", ['fields': formWebports, 'id': 'frm_webports']) }}
        <button id="cmddy-ports-on" class="btn btn-primary" type="button" disabled="disabled">{{ lang._('Use Ports 80 and 443') }}</button>
        <button id="cmddy-ports-off" class="btn btn-default" type="button" style="display:none">{{ lang._('Stop Using Them') }}</button>
    </div>
    <div id="localdns" class="tab-pane fade in">
        <p>{{ lang._('CMDdy can keep DNS records for its sites in this firewall, so devices on your LAN reach them directly. Add the service you use here, then turn it on in CMDdy.') }}</p>
        <p id="cmddy-dns-error" style="display:none"></p>
        <table class="table table-striped table-condensed">
            <colgroup><col style="width: 30%"/><col/><col style="width: 20%"/></colgroup>
            <thead><tr><th>{{ lang._('DNS Service') }}</th><th>{{ lang._('In CMDdy') }}</th><th></th></tr></thead>
            <tbody>
                <tr id="dns-dnsmasq"><td>Dnsmasq</td><td><span class="label label-default">-</span> <small></small></td>
                    <td><button class="btn btn-primary btn-xs" type="button" data-service="dnsmasq" style="display:none"></button></td></tr>
                <tr id="dns-unbound"><td>Unbound</td><td><span class="label label-default">-</span> <small></small></td>
                    <td><button class="btn btn-primary btn-xs" type="button" data-service="unbound" style="display:none"></button></td></tr>
            </tbody>
        </table>
        <p>{{ lang._('Adding one creates the OPNsense user cmddy-dns. It has no usable password, and its API key can only read, add and delete host records of Dnsmasq and Unbound. The records point to this firewall, so Caddy must use ports 80 and 443 (Web Ports tab).') }}</p>
        <p><a id="cmddy-dns-open" class="btn btn-default" target="_blank" rel="noopener"><i class="fa fa-external-link fa-fw"></i> {{ lang._('Open Local DNS in CMDdy') }}</a></p>
    </div>
</div>
