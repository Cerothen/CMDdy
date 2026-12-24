#!/usr/local/bin/php
<?php

/*
 * Adds this firewall's Dnsmasq and Unbound to CMDdy's Local DNS, turned off. They share an
 * API key of the OPNsense user "cmddy-dns", which may only edit their host records.
 * Installed by the cmddy package; run as root through configd (configctl cmddy localdns).
 *
 *   status                what CMDdy has, as JSON
 *   add dnsmasq|unbound   add one to CMDdy, with a new API key for both
 *   refresh               tell CMDdy about a changed web GUI port or LAN address
 *   remove                delete the OPNsense user and its key (package removal)
 */

require_once('config.inc');
require_once('util.inc');
require_once('interfaces.inc');
require_once(__DIR__ . '/api.inc');

use OPNsense\Auth\User;
use OPNsense\CMDdy\WebPorts;
use OPNsense\Core\Config;

const DNS_USER = 'cmddy-dns';   /* "cmddy" is the system account CMDdy runs as */
const DNS_PRIVILEGE = 'page-cmddy-localdns';
const DNS_SERVICES = ['dnsmasq' => 'opnsense_dnsmasq', 'unbound' => 'opnsense_unbound'];

/** Where CMDdy reaches OPNsense's API, and the address its sites have on the LAN. */
function target()
{
    global $config;
    $gui = $config['system']['webgui'] ?? [];
    $scheme = ($gui['protocol'] ?? 'https') === 'http' ? 'http' : 'https';
    $target = ['url' => $scheme . '://127.0.0.1' . (empty($gui['port']) ? '' : ':' . (int)$gui['port'])];
    foreach (array_filter(explode(',', (string)(new WebPorts())->lan_interfaces)) as $interface) {
        foreach (WebPorts::isUplink($interface) ? [] : interfaces_addresses([$interface]) as $info) {
            if ($info['family'] === 'inet') {
                return $target + ['ipv4' => $info['address']];
            }
        }
    }
    return $target;
}

/** The API keys of our user (ids only), or null without that user. */
function user_keys()
{
    $user = (new User())->getUserByName(DNS_USER);
    return $user === null ? null : array_column($user->apikeys->all(), 'key');
}

/** Changes the OPNsense users: $change gets the model and returns the user to check, if any. */
function change_users($change)
{
    Config::getInstance()->unlock();
    Config::getInstance()->lock();
    try {
        $mdl = new User();
        $user = $change($mdl);
        foreach ($user === null ? [] : $mdl->performValidation() as $message) {
            if (strpos($message->getField(), $user->__reference) !== false) {
                throw new CMDdyError((string)$message->getMessage());
            }
        }
        $mdl->serializeToConfig(false, true);
        Config::getInstance()->save(['username' => 'root', 'description' => 'CMDdy: API user for Local DNS']);
    } finally {
        Config::getInstance()->unlock();
    }
}

/** Keeps only the given API keys of our user. */
function keep_keys($keep)
{
    change_users(function ($mdl) use ($keep) {
        $user = $mdl->getUserByName(DNS_USER);
        foreach ($user->apikeys->all() as $key) {
            if (!in_array($key['key'], $keep, true)) {
                $user->apikeys->del($key['key']);
            }
        }
        return $user;
    });
}

function status()
{
    $data = cmddy_api('/api/opnsense/localdns');
    $keys = user_keys() ?? [];
    $services = [];
    foreach (DNS_SERVICES as $name => $provider) {
        $service = $data['services'][$provider] ?? ['present' => false];
        /* The key in CMDdy was deleted in OPNsense, or came from an earlier installation. */
        $service['broken'] = !empty($service['managed']) && !in_array($data['key'], $keys, true);
        $services[$name] = $service;
    }
    return ['services' => $services];
}

function add($service)
{
    if (!isset(DNS_SERVICES[$service])) {
        throw new CMDdyError('Unknown DNS service.');
    }
    $state = status()['services'][$service];
    if ($state['present'] && !$state['broken']) {
        return;
    }
    $old = user_keys() ?? [];
    /* OPNsense caches its list of privileges; the package may just have added ours. */
    @unlink('/var/lib/php/tmp/opnsense_acl_cache.json');
    $new = null;
    change_users(function ($mdl) use (&$new) {
        $user = $mdl->getUserByName(DNS_USER);
        if ($user === null) {
            $user = $mdl->user->Add();
            $user->name = DNS_USER;
            $user->descr = 'CMDdy Local DNS (API only)';
            /* Nobody knows this password, so the user can't sign in to the web GUI. */
            $user->password = $mdl->generatePasswordHash(bin2hex(random_bytes(32)));
            $user->priv = DNS_PRIVILEGE;
        }
        $new = $user->apikeys->add();
        return $user;
    });
    try {
        cmddy_api('/api/opnsense/localdns', ['provider' => DNS_SERVICES[$service], 'key' => $new['key'], 'secret' => $new['secret']] + target());
    } catch (CMDdyError $e) {
        keep_keys($old);
        throw $e;
    }
    /* CMDdy uses the new key for both services now. */
    keep_keys([$new['key']]);
}

function refresh()
{
    if (user_keys() === null) {
        return; /* nothing was added */
    }
    /* CMDdy may be starting after a port switch. */
    for ($try = 1;; $try++) {
        try {
            cmddy_api('/api/opnsense/localdns', target());
            return;
        } catch (CMDdyError $e) {
            if ($try === 10) {
                throw $e;
            }
            sleep(3);
        }
    }
}

function remove()
{
    if (user_keys() === null) {
        return;
    }
    change_users(function ($mdl) {
        foreach ($mdl->user->iterateItems() as $uuid => $user) {
            if ((string)$user->name === DNS_USER) {
                $mdl->user->del($uuid);
                break;
            }
        }
    });
}

$action = $argv[1] ?? '';
try {
    switch ($action) {
        case 'status':
            echo json_encode(status()), "\n";
            break;
        case 'add':
            add($argv[2] ?? '');
            echo json_encode(['result' => 'ok']), "\n";
            break;
        case 'refresh':
            refresh();
            break;
        case 'remove':
            remove();
            break;
        default:
            fwrite(STDERR, "usage: localdns.php status|add dnsmasq|add unbound|refresh|remove\n");
            exit(1);
    }
} catch (Throwable $e) {
    if ($action === 'status' || $action === 'add') {
        echo json_encode(['result' => 'failed', 'error' => $e->getMessage()]), "\n";
        exit(0);
    }
    fwrite(STDERR, 'CMDdy Local DNS: ' . $e->getMessage() . "\n");
    exit(1);
}
