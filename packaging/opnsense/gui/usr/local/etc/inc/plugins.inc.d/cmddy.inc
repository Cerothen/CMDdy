<?php

/*
 * Registers CMDdy with OPNsense's service list (Lobby dashboard, System > Diagnostics >
 * Services), so it can be started, stopped and restarted there. Installed by the cmddy package.
 */

function cmddy_enabled()
{
    if (!is_readable('/etc/rc.conf.d/cmddy')) {
        return false;
    }
    return preg_match('/^cmddy_enable="?YES"?/mi', file_get_contents('/etc/rc.conf.d/cmddy')) === 1;
}

function cmddy_services()
{
    $services = [];
    if (cmddy_enabled()) {
        $services[] = [
            'description' => gettext('CMDdy (Caddy manager)'),
            'configd' => [
                'restart' => ['cmddy restart'],
                'start' => ['cmddy start'],
                'stop' => ['cmddy stop'],
            ],
            'pidfile' => '/var/run/cmddy.pid',
            'name' => 'cmddy',
        ];
    }
    return $services;
}
