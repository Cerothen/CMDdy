<?php

/*
 * Requests to CMDdy's API on this firewall, with the key CMDdy makes for OPNsense's pages at
 * every start. Installed by the cmddy package.
 */

require_once('/usr/local/opnsense/mvc/app/models/OPNsense/CMDdy/Settings.php');

use OPNsense\CMDdy\Settings;

const KEY_FILE = '/var/db/cmddy/opnsense-stats.key';

class CMDdyError extends Exception
{
}

/** Returns the decoded answer; $body (POST) is sent as JSON. */
function cmddy_api($path, $body = null)
{
    $key = is_readable(KEY_FILE) ? trim((string)file_get_contents(KEY_FILE)) : '';
    if ($key === '') {
        throw new CMDdyError('CMDdy has no key for this page yet. Restart CMDdy.');
    }
    $ch = curl_init((Settings::uiHTTPS() ? 'https' : 'http') . '://' . Settings::uiHost() . ':' . Settings::uiPort() . $path);
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_HTTPHEADER => ['Authorization: Bearer ' . $key, 'Accept: application/json', 'Content-Type: application/json'],
        CURLOPT_CONNECTTIMEOUT => 2,
        CURLOPT_TIMEOUT => 6,
        CURLOPT_PROXY => '',
        // CMDdy's own interface on this firewall usually has a self-signed certificate.
        CURLOPT_SSL_VERIFYPEER => false,
        CURLOPT_SSL_VERIFYHOST => 0,
    ]);
    if ($body !== null) {
        curl_setopt($ch, CURLOPT_POSTFIELDS, json_encode($body));
    }
    $answer = curl_exec($ch);
    $code = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    if ($answer === false) {
        throw new CMDdyError('CMDdy did not answer: ' . curl_error($ch));
    }
    $data = json_decode($answer, true);
    if ($code !== 200 || !is_array($data)) {
        throw new CMDdyError($data['error'] ?? ('HTTP ' . $code));
    }
    return $data;
}
