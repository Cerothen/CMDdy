#!/usr/local/bin/php
<?php

/*
 * Prints CMDdy's global statistics as JSON for the CMDdy page and the dashboard widget:
 * {"running": bool, "stats": {...}} or {"running": bool, "error": "..."}.
 * Installed by the cmddy package; run as root through configd (configctl cmddy stats).
 */

require_once(__DIR__ . '/api.inc');

function cmddy_stats()
{
    exec('/bin/pgrep -F /var/run/cmddy.pid 2>/dev/null', $out, $stopped);
    if ($stopped) {
        return ['running' => false];
    }
    try {
        $data = cmddy_api('/api/stats');
    } catch (CMDdyError $e) {
        return ['running' => true, 'error' => $e->getMessage()];
    }
    if (!isset($data['global'])) {
        return ['running' => true, 'error' => 'CMDdy sent no statistics.'];
    }
    return ['running' => true, 'stats' => $data['global'], 'caddy_problem' => $data['caddy_problem'] ?? ''];
}

echo json_encode(cmddy_stats()), "\n";
