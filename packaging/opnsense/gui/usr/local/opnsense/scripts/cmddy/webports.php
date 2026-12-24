#!/usr/local/bin/php
<?php

/*
 * Puts Caddy on ports 80 and 443 and the OPNsense web GUI on another port, or back again.
 * Installed by the cmddy package; run as root through configd (configctl cmddy webports).
 *
 *   on         apply the settings of the CMDdy page (also after they changed)
 *   off        put the web GUI back on its old port and Caddy on its old ports
 *   sync       follow a changed LAN address or web GUI setting while it is on
 *   boot       the same before CMDdy starts
 *   uninstall  like "off", with CMDdy already stopped for good
 *   status     print the state as JSON
 *
 * "on" and "off" test the result and restore everything if the test fails.
 */

require_once('config.inc');
require_once('util.inc');
require_once('interfaces.inc');
require_once(__DIR__ . '/api.inc');

use OPNsense\CMDdy\WebPorts;
use OPNsense\Firewall\Util;

const CMDDY_DIR = '/usr/local/etc/cmddy';
const STATE_FILE = CMDDY_DIR . '/webports.json';        /* what is applied, for this script and the firewall rules */
const CADDY_FILE = CMDDY_DIR . '/opnsense.json';        /* what CMDdy reads */
const LIGHTTPD_FILE = '/usr/local/etc/lighttpd_webgui/conf.d/cmddy.conf';
const RESULT_FILE = '/var/run/cmddy-webports.json';     /* how the last switch went */
/* Opened with "e": the services a switch starts must not inherit the lock and keep it. */
const LOCK_FILE = '/var/run/cmddy-webports.lck';

/* The web GUI sees Caddy as its visitor. Believe the address Caddy passes on, from this
 * firewall only, so logins are logged and locked out by their real address. */
const LIGHTTPD_CONF = <<<'EOD'
# Written by CMDdy (Services > CMDdy). Removed when the web GUI moves back.
server.modules += ( "mod_extforward" )
extforward.headers = ( "X-Forwarded-For" )
extforward.forwarder = ( "127.0.0.1" => "trust" )

EOD;

class SwitchError extends Exception
{
}

function read_json($file)
{
    $data = is_readable($file) ? json_decode((string)file_get_contents($file), true) : null;
    return is_array($data) ? $data : [];
}

/** Writes a file in one step (null removes it), so nothing ever reads half of it. */
function put_file($file, $content, $mode = 0600, $group = null)
{
    if ($content === null) {
        @unlink($file);
        return;
    }
    @mkdir(dirname($file), 0755, true);
    $tmp = $file . '.tmp';
    if (file_put_contents($tmp, $content) === false) {
        throw new SwitchError("Could not write {$file}.");
    }
    chmod($tmp, $mode);
    if ($group !== null) {
        chgrp($tmp, $group);
    }
    rename($tmp, $file);
}

function result($state, $message)
{
    put_file(RESULT_FILE, json_encode(['state' => $state, 'message' => $message, 'time' => time()]), 0644);
    if ($state !== 'running') {
        log_msg("CMDdy web ports: {$message}", $state === 'failed' ? LOG_ERR : LOG_NOTICE);
    }
}

/** The web GUI's port and whether its own redirect from port 80 is off. */
function gui_settings()
{
    global $config;
    $gui = $config['system']['webgui'];
    return ['port' => (string)($gui['port'] ?? ''), 'noredirect' => isset($gui['disablehttpredirect'])];
}

function gui_scheme()
{
    global $config;
    return ($config['system']['webgui']['protocol'] ?? 'https') === 'http' ? 'http' : 'https';
}

function gui_port($port)
{
    return $port !== '' ? (int)$port : (gui_scheme() === 'https' ? 443 : 80);
}

function set_gui($settings, $why)
{
    global $config;
    if ($settings == gui_settings()) {
        return;
    }
    $config['system']['webgui']['port'] = $settings['port'];
    if ($settings['noredirect']) {
        $config['system']['webgui']['disablehttpredirect'] = true;
    } else {
        unset($config['system']['webgui']['disablehttpredirect']);
    }
    write_config("CMDdy: {$why}");
}

/**
 * The VPN networks that may see the web GUI. One that contains an address of an interface
 * leading to the internet is left out: its neighbours there could pass for VPN visitors
 * (some providers use the range Tailscale uses).
 */
function vpn_networks($state)
{
    $uplink = [];
    foreach (array_keys($GLOBALS['config']['interfaces'] ?? []) as $interface) {
        if (WebPorts::isUplink($interface)) {
            $uplink = array_merge($uplink, array_column(interfaces_addresses([$interface]), 'address'));
        }
    }
    $networks = [];
    foreach ($state['vpn_networks'] ?? [] as $network) {
        if (strpos($network, '/') === false) {
            $network .= strpos($network, ':') !== false ? '/128' : '/32';
        }
        $inside = array_filter($uplink, function ($address) use ($network) {
            return Util::isIPInCIDR($address, $network);
        });
        if (WebPorts::isPrivateNetwork($network) && !$inside) {
            $networks[] = $network;
        }
    }
    return $networks;
}

/**
 * This firewall's own addresses in a VPN network, such as its Tailscale address. While the
 * VPN is down (at boot, it starts after CMDdy) the last known ones stay.
 */
function vpn_addresses($network)
{
    $in = function ($address) use ($network) {
        return Util::isIPInCIDR($address, $network);
    };
    $now = array_column(interfaces_addresses(array_keys(legacy_interfaces_details())), 'address');
    return array_filter($now, $in) ?: array_filter(read_json(CADDY_FILE)['gui']['addresses'] ?? [], $in);
}

/** The networks of Tailscale's own interface, or [] when it isn't in use here. */
function tailscale_networks()
{
    $found = [];
    foreach (interfaces_addresses(['tailscale0']) as $info) {
        foreach (['100.64.0.0/10', 'fd7a:115c:a1e0::/48'] as $network) {
            if (Util::isIPInCIDR($info['address'], $network)) {
                $found[] = $network;
            }
        }
    }
    return vpn_networks(['vpn_networks' => array_values(array_unique($found))]);
}

/** Whether Caddy shows the web GUI on 80 and 443. Switches of earlier versions always did. */
function shows_gui($state)
{
    return $state['show_gui'] ?? true;
}

/** The LAN addresses and networks the web GUI is shown on, and its current port, for CMDdy. */
function caddy_settings($state)
{
    $addresses = [];
    $networks = [];
    foreach (shows_gui($state) ? $state['lan_interfaces'] : [] as $interface) {
        if (WebPorts::isUplink($interface)) {
            continue;
        }
        foreach (interfaces_addresses([$interface]) as $info) {
            if ($info['scope'] || $info['tentative'] || $info['deprecated'] || $info['detached'] || empty($info['bits'])) {
                continue;
            }
            $addresses[] = $info['address'];
            $networks[] = $info['address'] . '/' . $info['bits'];
        }
    }
    /* Without a LAN address there is nothing to show: sync() then keeps the last settings. */
    foreach (empty($addresses) ? [] : vpn_networks($state) as $network) {
        $addresses = array_values(array_unique(array_merge($addresses, vpn_addresses($network))));
        $networks[] = $network;
    }
    return [
        'http_port' => 80,
        'https_port' => 443,
        'gui' => [
            'scheme' => gui_scheme(),
            'port' => gui_port(gui_settings()['port']),
            'addresses' => array_values(array_unique($addresses)),
            'networks' => array_values(array_unique($networks)),
            'allow_self' => shows_gui($state) && !empty($state['vpn_lan']),
        ],
    ];
}

function put_caddy_settings($settings)
{
    put_file(CADDY_FILE, json_encode($settings, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n", 0640, 'cmddy');
}

function fetch($url)
{
    $ch = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_HEADER => true,
        CURLOPT_CONNECTTIMEOUT => 3,
        CURLOPT_TIMEOUT => 8,
        CURLOPT_PROXY => '',
        /* Both ends are this firewall, with self-signed certificates. */
        CURLOPT_SSL_VERIFYPEER => false,
        CURLOPT_SSL_VERIFYHOST => 0,
    ]);
    $body = curl_exec($ch);
    curl_close($ch);
    return $body === false ? '' : $body;
}

function wait_for($url, $text, $seconds)
{
    for ($end = time() + $seconds; time() < $end; sleep(2)) {
        if (stripos(fetch($url), $text) !== false) {
            return true;
        }
    }
    return false;
}

function gui_answers($port, $seconds = 40)
{
    return wait_for(gui_scheme() . "://127.0.0.1:{$port}/", 'usernamefld', $seconds);
}

/** Caddy answers the firewall itself with a marker instead of the web GUI. */
function caddy_answers($address, $seconds = 90)
{
    $host = strpos($address, ':') !== false ? "[{$address}]" : $address;
    return wait_for("https://{$host}/", 'X-CMDdy-OPNsense: gui', $seconds);
}

/** Without the web GUI on 443 there is no page to check, so ask CMDdy whether Caddy runs. */
function caddy_runs($seconds = 90)
{
    for ($end = time() + $seconds; time() < $end; sleep(2)) {
        $out = [];
        exec('/usr/local/bin/php /usr/local/opnsense/scripts/cmddy/stats.php 2>/dev/null', $out);
        if (!empty(json_decode(implode('', $out), true)['stats']['caddy']['running'])) {
            return true;
        }
    }
    return false;
}

function cmddy_running()
{
    return mwexecf('/usr/local/etc/rc.d/cmddy status', [], true) === 0;
}

function lowports($action)
{
    return mwexecf('/bin/sh /usr/local/opnsense/scripts/cmddy/lowports.sh %s', [$action]) === 0;
}

function restart_gui()
{
    mwexecf('/usr/local/etc/rc.restart_webgui');
}

/** Whether the web GUI is on a port Caddy needs. Otherwise it stays where it is. */
function gui_in_the_way()
{
    return in_array(gui_port(gui_settings()['port']), [80, 443], true);
}

/** Everything a switch changes, so a failed one can be undone. */
function snapshot()
{
    $snap = ['gui' => gui_settings(), 'files' => []];
    foreach ([STATE_FILE, CADDY_FILE, LIGHTTPD_FILE] as $file) {
        $snap['files'][$file] = is_file($file) ? file_get_contents($file) : null;
    }
    return $snap;
}

/**
 * Applies the settings on disk to the running services. CMDdy stops first: whichever of
 * the two gets ports 80 and 443 next, they are free by then.
 */
function restart_all($cmddy)
{
    if ($cmddy) {
        mwexecf('/usr/local/etc/rc.d/cmddy stop', [], true);
    }
    restart_gui();
    configd_run('filter reload');
    if (!is_file(CADDY_FILE)) {
        lowports('off');
    }
    if ($cmddy) {
        mwexecf('/usr/local/etc/rc.d/cmddy start', [], true);
        configd_run('cmddy localdns refresh', true);
    }
}

function restore($snap)
{
    set_gui($snap['gui'], 'put the web GUI back after a failed port switch');
    put_file(STATE_FILE, $snap['files'][STATE_FILE]);
    put_file(CADDY_FILE, $snap['files'][CADDY_FILE], 0640, 'cmddy');
    put_file(LIGHTTPD_FILE, $snap['files'][LIGHTTPD_FILE], 0644);
    restart_all(true);
}

/**
 * CMDdy keeps its old ports while changes wait to be applied, so ask before starting.
 * The ports are only given to a Caddy that works.
 */
function check_cmddy($turn_on = false)
{
    if (!cmddy_running()) {
        throw new SwitchError('Start CMDdy first.');
    }
    if ($turn_on) {
        try {
            $problem = cmddy_api('/api/stats')['caddy_problem'] ?? '';
        } catch (CMDdyError $e) {
            throw new SwitchError($e->getMessage());
        }
        if ($problem !== '') {
            throw new SwitchError('CMDdy has no working Caddy yet. Download or build one in CMDdy, then try again. (' . $problem . ')');
        }
    }
    $cmd = '/usr/local/bin/cmddy opnsense-check --config ' . CMDDY_DIR . '/config.yaml --datadir /var/db/cmddy';
    $out = [];
    exec('/usr/bin/su -m cmddy -c ' . escapeshellarg($cmd) . ' 2>/dev/null', $out);
    $check = json_decode(implode('', $out), true);
    if (!is_array($check)) {
        throw new SwitchError('Could not read CMDdy\'s settings.');
    }
    if ($check['pending']) {
        throw new SwitchError('CMDdy has changes that are not applied yet. Apply or revert them in CMDdy, then try again.');
    }
    if (!$check['auto_start']) {
        throw new SwitchError('Turn on "Start Caddy with CMDdy" in CMDdy (Proxy Settings > Caddy), then try again.');
    }
}

/** Ports the switch needs must be free, or held by what is about to leave them. */
function check_ports($gui_port)
{
    $current = gui_port(gui_settings()['port']);
    $out = [];
    exec('/usr/bin/sockstat -46l -P tcp -p ' . escapeshellarg("80,443,{$gui_port}"), $out);
    foreach (array_slice($out, 1) as $line) {
        /* USER COMMAND PID FD PROTO LOCAL-ADDRESS FOREIGN-ADDRESS */
        $col = preg_split('/\s+/', trim($line));
        if (count($col) < 6) {
            continue;
        }
        $port = (int)substr(strrchr($col[5], ':'), 1);
        $web_gui = strpos($col[1], 'lighttpd') === 0 && in_array($port, [80, 443, $current], true);
        $caddy = $col[0] === 'cmddy' && $port !== (int)$gui_port;
        if (!$web_gui && !$caddy) {
            throw new SwitchError(sprintf('Port %d is in use by %s.', $port, $col[1]));
        }
    }
}

function switch_on()
{
    $mdl = new WebPorts();
    foreach ($mdl->performValidation(true) as $message) {
        throw new SwitchError((string)$message->getMessage());
    }
    check_cmddy(true);
    $move = gui_in_the_way();
    $port = $move ? (string)$mdl->gui_port : gui_settings()['port'];
    $old = read_json(STATE_FILE);
    $snap = snapshot();
    check_ports($port);
    $state = [
        'gui_port' => $port,
        'show_gui' => (string)$mdl->show_gui === '1',
        'lan_interfaces' => array_values(array_filter(explode(',', (string)$mdl->lan_interfaces))),
        'wan_interfaces' => array_values(array_filter(explode(',', (string)$mdl->wan_interfaces))),
        'vpn_networks' => array_values(array_filter(explode(',', (string)$mdl->vpn_networks))),
        'vpn_lan' => (string)$mdl->vpn_lan === '1',
        /* From now on the page leaves the VPN settings as they were applied. */
        'tailscale' => !empty(tailscale_networks()) || !empty($old['tailscale']),
        'firewall' => (string)$mdl->firewall === '1',
        /* What "off" goes back to: the settings from before the first switch. */
        'before' => $old['before'] ?? $snap['gui'],
    ];
    if (count(vpn_networks($state)) !== count($state['vpn_networks'])) {
        throw new SwitchError('A VPN network contains the address of an interface that leads to the internet. Enter a smaller network.');
    }
    $caddy = caddy_settings($state);
    if (shows_gui($state) && empty($caddy['gui']['addresses'])) {
        throw new SwitchError('The internal interfaces have no IP address.');
    }
    $caddy['gui']['port'] = (int)$port;
    result('running', $move ? "Moving the web GUI to port {$port}." : 'Giving ports 80 and 443 to Caddy.');
    try {
        put_file(STATE_FILE, json_encode($state));
        put_caddy_settings($caddy);
        put_file(LIGHTTPD_FILE, shows_gui($state) ? LIGHTTPD_CONF : null, 0644);
        set_gui(['port' => $port, 'noredirect' => true], $move ? "move the web GUI to port {$port}" : 'keep port 80 for Caddy');
        if (!lowports('on')) {
            throw new SwitchError('FreeBSD\'s mac_portacl module could not be set up, so CMDdy can\'t use ports 80 and 443.');
        }
        restart_all(true);
        if (!gui_answers($port)) {
            throw new SwitchError("The web GUI did not answer on port {$port}.");
        }
        if (!shows_gui($state)) {
            if (!caddy_runs()) {
                throw new SwitchError('Caddy did not start on ports 80 and 443. CMDdy shows why.');
            }
        } elseif (!caddy_answers($caddy['gui']['addresses'][0])) {
            throw new SwitchError('Caddy did not answer on port 443. Check in CMDdy that Caddy is running and that no host uses the firewall\'s IP address.');
        }
    } catch (Throwable $e) {
        restore($snap);
        throw new SwitchError($e->getMessage() . ' Everything was put back as it was.');
    }
    result('ok', "Caddy uses ports 80 and 443. The web GUI is on port {$port}.");
}

function switch_off($uninstall = false)
{
    $state = read_json(STATE_FILE);
    if (empty($state)) {
        throw new SwitchError('Caddy does not use ports 80 and 443.');
    }
    if (!$uninstall) {
        check_cmddy();
    }
    $snap = snapshot();
    $before = $state['before'];
    if (!in_array(gui_port($before['port']), [80, 443], true)) {
        /* It was not moved by the switch, so it stays where it is now. */
        $before['port'] = $snap['gui']['port'];
    }
    result('running', 'Taking ports 80 and 443 from Caddy.');
    try {
        foreach ([STATE_FILE, CADDY_FILE, LIGHTTPD_FILE] as $file) {
            put_file($file, null);
        }
        set_gui($before, 'web GUI on port ' . gui_port($before['port']));
        restart_all(!$uninstall);
        if (!gui_answers(gui_port($before['port']))) {
            throw new SwitchError('The web GUI did not answer on port ' . gui_port($before['port']) . '.');
        }
    } catch (Throwable $e) {
        if ($uninstall) {
            throw $e; /* there is no CMDdy to go back to */
        }
        restore($snap);
        throw new SwitchError($e->getMessage() . ' Everything was put back as it was.');
    }
    result('ok', 'The web GUI is on port ' . gui_port($before['port']) . '. Caddy uses the ports set in CMDdy.');
}

/** Follows changes made elsewhere in OPNsense while the web GUI is moved. */
function sync($boot)
{
    $state = read_json(STATE_FILE);
    if (empty($state)) {
        return;
    }
    $gui = gui_settings();
    if (gui_in_the_way()) {
        /* Someone moved the web GUI back by hand. It needs the port more than Caddy does. */
        foreach ([STATE_FILE, CADDY_FILE, LIGHTTPD_FILE] as $file) {
            put_file($file, null);
        }
        if ($boot) {
            lowports('off');
            restart_gui();
        } else {
            restart_all(cmddy_running());
        }
        result('ok', 'The web GUI port was changed in OPNsense, so Caddy left ports 80 and 443.');
        return;
    }
    if (!$gui['noredirect']) {
        /* Its redirect would need port 80, and the web GUI doesn't start without it. */
        set_gui(['port' => $gui['port'], 'noredirect' => true], 'keep port 80 for Caddy');
        restart_gui();
    }
    $caddy = caddy_settings($state);
    /* An interface that is down for a moment keeps its last address. */
    if ((shows_gui($state) && empty($caddy['gui']['addresses'])) || $caddy == read_json(CADDY_FILE)) {
        return;
    }
    put_caddy_settings($caddy);
    if ($state['gui_port'] !== $gui['port']) {
        $state['gui_port'] = $gui['port'];
        put_file(STATE_FILE, json_encode($state));
    }
    if (!$boot && cmddy_running()) {
        mwexecf('/usr/local/etc/rc.d/cmddy stop', [], true);
        mwexecf('/usr/local/etc/rc.d/cmddy start', [], true);
    }
    log_msg('CMDdy web ports: updated the LAN addresses and web GUI port for Caddy');
}

$action = $argv[1] ?? '';
if ($action === 'status') {
    $state = read_json(STATE_FILE);
    $result = read_json(RESULT_FILE);
    if (($result['state'] ?? '') === 'running' && flock(fopen(LOCK_FILE, 'ce'), LOCK_SH | LOCK_NB)) {
        /* No switch is running, so that one was cut off. "active" says where things stand. */
        $result = ['state' => 'ok', 'message' => ''] + $result;
    }
    echo json_encode([
        'active' => !empty($state),
        'before_port' => empty($state) ? '' : (string)gui_port($state['before']['port']),
        'gui_port' => (string)gui_port(gui_settings()['port']),
        'gui_scheme' => gui_scheme(),
        'move_gui' => gui_in_the_way(),
        /* For the page to fill in, until settings were applied with Tailscale running. */
        'tailscale' => empty($state['tailscale']) ? tailscale_networks() : [],
    ] + $result), "\n";
    exit(0);
}

$lock = fopen(LOCK_FILE, 'ce');
flock($lock, LOCK_EX);
/* Another run may have changed the configuration while this one waited. */
OPNsense\Core\Config::getInstance()->forceReload();
$config = parse_config();
try {
    switch ($action) {
        case 'on':
            switch_on();
            break;
        case 'off':
            switch_off();
            break;
        case 'uninstall':
            switch_off(true);
            break;
        case 'sync':
        case 'boot':
            sync($action === 'boot');
            break;
        default:
            fwrite(STDERR, "usage: webports.php on|off|sync|boot|uninstall|status\n");
            exit(1);
    }
} catch (Throwable $e) {
    result('failed', $e->getMessage());
    fwrite(STDERR, $e->getMessage() . "\n");
    exit(1);
}
