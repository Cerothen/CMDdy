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

    /** Address this firewall reaches its own CMDdy at. */
    public static function uiHost()
    {
        $addr = (string)self::value('listen_addr');
        if (preg_match('/^\[?([0-9A-Za-z.:-]+?)\]?:\d+$/', $addr, $m) && !in_array($m[1], ['', '0.0.0.0', '::'], true)) {
            return strpos($m[1], ':') !== false ? '[' . $m[1] . ']' : $m[1];
        }
        return '127.0.0.1';
    }
}
