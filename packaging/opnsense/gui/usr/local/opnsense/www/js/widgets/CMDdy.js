/*
 * CMDdy overview for the OPNsense dashboard. Uses the dashboard's own table and text
 * classes only, so it follows the active theme. Installed by the cmddy package.
 */

export default class CMDdy extends BaseTableWidget {
    constructor() {
        super();
        this.tickTimeout = 15;
    }

    getMarkup() {
        return $('<div></div>').append(this.createTable('cmddy-table', {
            headerPosition: 'left'
        }));
    }

    async onWidgetTick() {
        const rows = this.rows(await this.ajaxCall('/api/cmddy/stats/dashboard'));
        if (!this.dataChanged('cmddy', rows)) {
            return;
        }
        $('.cmddy-tooltip').tooltip('hide');
        this.updateTable('cmddy-table', rows);
        $('.cmddy-tooltip').tooltip({container: 'body'});
    }

    rows(data) {
        const t = this.translations;
        const stats = data.stats || {};
        const caddy = stats.caddy || {};
        const rows = [[t.services, [
            this.service('CMDdy', data.running),
            this.service('Caddy', data.running && caddy.running)
        ]]];
        if (!data.stats) {
            if (data.error) {
                rows.push([t.unavailable, this.text(data.error)]);
            }
            return rows;
        }
        if (caddy.pending_changes) {
            rows[0][1].push(this.text(t.pending, 'text-warning'));
        }

        const health = stats.health || {};
        rows.push([t.hosts, this.text(`${this.number(health.down)} ${t.of} ${this.number(caddy.hosts_total)}`,
            health.down ? 'text-danger' : 'text-success', (health.down_hosts || []).join(', '))]);

        const traffic = stats.traffic || {};
        if (traffic.error || traffic.bytes_total === undefined) {
            rows.push([t.bandwidth, this.text(t.unavailable, 'text-muted')]);
        } else {
            rows.push([t.bandwidth, this.text(this.bytes(traffic.bytes_total), '',
                `${t.received} ${this.bytes(traffic.bytes_in)}, ${t.sent} ${this.bytes(traffic.bytes_out)}, ${t.since}`)]);
            rows.push([t.connections, this.text(this.number(traffic.active_connections))]);
        }

        const requests = stats.requests || {};
        if (requests.total !== undefined) {
            const errors = requests.server_errors || 0;
            rows.push([t.requests, this.text(this.number(requests.total)) +
                (errors ? ', ' + this.text(`${this.number(errors)} ${t.errors}`, 'text-danger') : '')]);
        }

        const threats = stats.threats || {};
        rows.push([t.bans, threats.engine_enabled
            ? this.text(`${this.number(threats.active_bans)} ${t.active}, ${this.number(threats.bans_last_24h)} ${t.recent}`)
            : this.text(t.off, 'text-muted')]);

        const certs = stats.certificates || {};
        if (certs.total !== undefined) {
            let note = '';
            if (certs.expired) {
                note = ', ' + this.text(`${this.number(certs.expired)} ${t.expired}`, 'text-danger');
            } else if (certs.expiring) {
                note = ', ' + this.text(`${this.number(certs.expiring)} ${t.expiring}`, 'text-warning');
            }
            rows.push([t.certificates, this.text(this.number(certs.total)) + note]);
        }

        const tunnel = stats.tunnel || {};
        if (tunnel.enabled) {
            rows.push([t.tunnel, this.text(tunnel.state, tunnel.state === 'connected' ? 'text-success' : 'text-warning', tunnel.last_error)]);
        }
        return rows;
    }

    service(name, running) {
        const state = running ? this.translations.running : this.translations.stopped;
        return `<i class="fa fa-circle ${running ? 'text-success' : 'text-danger'}" style="font-size: 11px;"></i>&nbsp; ` +
            this.text(`${name}: ${state}`);
    }

    /* Escaped text, with an optional theme colour class and tooltip. */
    text(value, cls = '', title = '') {
        const $text = $('<span>').addClass(cls).text(value);
        if (title) {
            $text.addClass('cmddy-tooltip').css('cursor', 'help').attr({'data-toggle': 'tooltip', 'title': title});
        }
        return $text.prop('outerHTML');
    }

    number(value) {
        return Number(value || 0).toLocaleString();
    }

    bytes(value) {
        return this._formatBytes(value) || '0 B';
    }
}
