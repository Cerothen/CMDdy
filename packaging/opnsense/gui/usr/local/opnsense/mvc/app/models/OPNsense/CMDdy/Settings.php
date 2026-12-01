<?php

/*
 * Reads the few values the OPNsense page needs from CMDdy's config.yaml (no YAML
 * library: the keys are top-level scalars).
 */

namespace OPNsense\CMDdy;

class Settings
{
    const CONFIG = '/usr/local/etc/cmddy/config.yaml';

    private static function value($key)
    {
        if (!is_readable(self::CONFIG)) {
            return null;
        }
        foreach (file(self::CONFIG) as $line) {
            if (preg_match('/^' . preg_quote($key, '/') . ':\s*"?([^"#\r\n]*)"?/', $line, $m)) {
                return trim($m[1]);
            }
        }
        return null;
    }

    public static function uiPort()
    {
        $addr = self::value('listen_addr');
        if ($addr && preg_match('/:(\d+)$/', $addr, $m)) {
            return (int)$m[1];
        }
        return 10440;
    }

    public static function uiHTTPS()
    {
        return strtolower((string)self::value('ui_tls')) !== 'off';
    }

    /** Token file for the Statistics API, written by the CMDdy page (root only). */
    const STATS_TOKEN = '/usr/local/etc/cmddy/opnsense-stats.token';

    /** Address the page uses to reach CMDdy on this firewall. */
    public static function uiHost()
    {
        $addr = (string)self::value('listen_addr');
        if (preg_match('/^\[?([0-9A-Za-z.:-]+?)\]?:\d+$/', $addr, $m) && !in_array($m[1], ['', '0.0.0.0', '::'], true)) {
            return strpos($m[1], ':') !== false ? '[' . $m[1] . ']' : $m[1];
        }
        return '127.0.0.1';
    }

    /** URL path of CMDdy's read-only Statistics API. */
    public static function statsPath()
    {
        $p = (string)self::value('stats_api_path');
        return $p !== '' && $p[0] === '/' ? $p : '/api/v1/stats';
    }

    public static function statsToken()
    {
        return is_readable(self::STATS_TOKEN) ? trim((string)file_get_contents(self::STATS_TOKEN)) : '';
    }
}
