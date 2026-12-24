#!/usr/local/bin/php
<?php

/*
 * Prints CMDdy's global statistics as JSON for the CMDdy page and the dashboard widget:
 * {"running": bool, "stats": {...}} or {"running": bool, "error": "..."}.
 * CMDdy makes a new key at every start that only reads these statistics.
 * Installed by the cmddy package; run as root through configd (configctl cmddy stats).
 */

require_once('/usr/local/opnsense/mvc/app/models/OPNsense/CMDdy/Settings.php');

use OPNsense\CMDdy\Settings;

const KEY_FILE = '/var/db/cmddy/opnsense-stats.key';

function cmddy_stats()
{
    exec('/bin/pgrep -F /var/run/cmddy.pid 2>/dev/null', $out, $stopped);
    if ($stopped) {
        return ['running' => false];
    }
    $key = is_readable(KEY_FILE) ? trim((string)file_get_contents(KEY_FILE)) : '';
    if ($key === '') {
        return ['running' => true, 'error' => 'Restart CMDdy to show its statistics.'];
    }
    $ch = curl_init((Settings::uiHTTPS() ? 'https' : 'http') . '://' . Settings::uiHost() . ':' . Settings::uiPort() . '/api/stats');
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_HTTPHEADER => ['Authorization: Bearer ' . $key, 'Accept: application/json'],
        CURLOPT_CONNECTTIMEOUT => 2,
        CURLOPT_TIMEOUT => 4,
        // CMDdy's own interface on this firewall usually has a self-signed certificate.
        CURLOPT_SSL_VERIFYPEER => false,
        CURLOPT_SSL_VERIFYHOST => 0,
    ]);
    $body = curl_exec($ch);
    $code = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    if ($body === false) {
        return ['running' => true, 'error' => 'CMDdy did not answer: ' . curl_error($ch)];
    }
    $data = json_decode($body, true);
    if ($code !== 200 || !isset($data['global'])) {
        return ['running' => true, 'error' => $data['error'] ?? ('HTTP ' . $code)];
    }
    return ['running' => true, 'stats' => $data['global']];
}

echo json_encode(cmddy_stats()), "\n";
