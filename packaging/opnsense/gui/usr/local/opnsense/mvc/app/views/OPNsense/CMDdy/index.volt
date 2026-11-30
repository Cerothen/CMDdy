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
    <ul>
        <li>{{ lang._('Allow TCP %s from your LAN only (Firewall > Rules > LAN).')|format(cmddyPort) }}</li>
        <li>{{ lang._('Caddy listens on ports 10080 (HTTP) and 10443 (HTTPS) by default. To publish sites, forward WAN 80 and 443 to 127.0.0.1 ports 10080 and 10443 (Firewall > NAT > Port Forward).') }}</li>
        <li>{{ lang._('Config: /usr/local/etc/cmddy/config.yaml. Data: /var/db/cmddy. Log: /var/log/cmddy/cmddy.log.') }}</li>
        <li>{{ lang._('Turn on Services > Monit to have CMDdy restarted if it stops answering.') }}</li>
    </ul>
</div>
