<?php

/*
 * /api/cmddy/stats/dashboard: reads CMDdy's Statistics API (scope=global) on this firewall
 * for the status dashboard on the CMDdy page. /api/cmddy/stats/token (POST) saves the
 * API token. Installed by the cmddy package.
 */

namespace OPNsense\CMDdy\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\CMDdy\Settings;

class StatsController extends ApiControllerBase
{
    public function dashboardAction()
    {
        $token = Settings::statsToken();
        if ($token === '') {
            return ['configured' => false];
        }
        $url = (Settings::uiHTTPS() ? 'https' : 'http') . '://' . Settings::uiHost() . ':' . Settings::uiPort()
            . Settings::statsPath() . '?scope=global';
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_HTTPHEADER => ['Authorization: Bearer ' . $token, 'Accept: application/json'],
            CURLOPT_CONNECTTIMEOUT => 3,
            CURLOPT_TIMEOUT => 8,
            // CMDdy's own interface on this firewall usually has a self-signed certificate.
            CURLOPT_SSL_VERIFYPEER => false,
            CURLOPT_SSL_VERIFYHOST => 0,
        ]);
        $body = curl_exec($ch);
        $code = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $err = curl_error($ch);
        curl_close($ch);
        if ($body === false) {
            return ['configured' => true, 'error' => 'CMDdy did not answer: ' . $err];
        }
        $data = json_decode($body, true);
        if ($code !== 200 || !is_array($data)) {
            $msg = is_array($data) && isset($data['error']) ? $data['error'] : ('HTTP ' . $code);
            return ['configured' => true, 'error' => $msg];
        }
        return ['configured' => true, 'stats' => $data];
    }

    public function tokenAction()
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed', 'message' => 'POST required'];
        }
        $token = trim((string)$this->request->getPost('token'));
        if ($token === '') {
            @unlink(Settings::STATS_TOKEN);
            return ['result' => 'ok'];
        }
        if (!preg_match('/^[A-Za-z0-9_-]{8,128}$/', $token)) {
            return ['result' => 'failed', 'message' => 'That does not look like a CMDdy API token.'];
        }
        $old = umask(0077);
        $ok = file_put_contents(Settings::STATS_TOKEN, $token . "\n") !== false;
        umask($old);
        @chmod(Settings::STATS_TOKEN, 0600);
        return $ok ? ['result' => 'ok'] : ['result' => 'failed', 'message' => 'Could not save the token.'];
    }
}
