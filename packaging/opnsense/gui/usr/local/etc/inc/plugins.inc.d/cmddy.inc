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

/** What the port switch applied (scripts/cmddy/webports.php), or [] when it is off. */
function cmddy_webports()
{
    $file = '/usr/local/etc/cmddy/webports.json';
    $state = is_readable($file) ? json_decode((string)file_get_contents($file), true) : null;
    return is_array($state) ? $state : [];
}

/**
 * A changed LAN address or web GUI setting reaches CMDdy without a new switch. Saving
 * System > Settings > Administration runs the "dns" event, address changes "newwanip".
 */
function cmddy_configure()
{
    return [
        'dns' => ['cmddy_webports_sync'],
        'newwanip' => ['cmddy_webports_sync'],
    ];
}

function cmddy_webports_sync($verbose = false)
{
    if (!empty(cmddy_webports())) {
        configd_run('cmddy webports sync', true);
    }
    /* Local DNS uses OPNsense's API at the web GUI's address. */
    configd_run('cmddy localdns refresh', true);
}

/**
 * Lets visitors reach Caddy on the web ports. Not "quick" and placed before the rules made
 * in the GUI, so a block rule there still wins. The priority stays below 100000: the Rules
 * page groups rules by its first of six digits, has no group for 1 and then fails to load.
 */
function cmddy_firewall(\OPNsense\Firewall\Plugin $fw)
{
    $state = cmddy_webports();
    if (empty($state['firewall'])) {
        return;
    }
    foreach (array_merge($state['wan_interfaces'], $state['lan_interfaces']) as $interface) {
        foreach ([['tcp', '80'], ['tcp', '443'], ['udp', '443']] as list($protocol, $port)) {
            $fw->registerFilterRule(99999, [
                'type' => 'pass',
                'direction' => 'in',
                'quick' => false,
                'interface' => $interface,
                'ipprotocol' => 'inet46',
                'protocol' => $protocol,
                'to' => $interface . 'ip',
                'to_port' => $port,
                'statetype' => 'keep',
                'descr' => 'CMDdy: allow web traffic to Caddy',
                '#ref' => 'ui/cmddy/',
            ]);
        }
    }
}
