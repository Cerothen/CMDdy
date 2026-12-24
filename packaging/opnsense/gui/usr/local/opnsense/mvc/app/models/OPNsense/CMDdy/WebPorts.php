<?php

/*
 * Settings of the "Web Ports" part of the CMDdy page. They take effect when
 * scripts/cmddy/webports.php applies them. Installed by the cmddy package.
 */

namespace OPNsense\CMDdy;

use OPNsense\Base\BaseModel;
use OPNsense\Base\Messages\Message;
use OPNsense\Core\Config;
use OPNsense\Firewall\Util;

class WebPorts extends BaseModel
{
    /** Address types of an interface that gets its address from a provider. */
    const UPLINK_TYPES = ['dhcp', 'ppp', 'pppoe', 'pptp', 'l2tp', 'dhcp6', 'slaac', '6rd', '6to4'];

    /** Address ranges that are not routed on the internet: the only ones a VPN network may be in. */
    const PRIVATE_RANGES = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', 'fc00::/7'];

    /** Whether a network (or address) lies completely in one of the private ranges. */
    public static function isPrivateNetwork($network)
    {
        $parts = explode('/', $network);
        foreach (self::PRIVATE_RANGES as $range) {
            if ((int)($parts[1] ?? 128) >= (int)explode('/', $range)[1] && Util::isIPInCIDR($parts[0], $range)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Whether an interface leads to the internet: it has a gateway, or its address comes
     * from a provider. The web GUI is never offered there.
     */
    public static function isUplink($name)
    {
        $interfaces = Config::getInstance()->object()->interfaces;
        if ($name === 'wan') {
            return true;
        }
        if (empty($interfaces->$name)) {
            return false;
        }
        foreach (['gateway', 'gatewayv6'] as $key) {
            if (!in_array((string)$interfaces->$name->$key, ['', 'none'], true)) {
                return true;
            }
        }
        return in_array((string)$interfaces->$name->ipaddr, self::UPLINK_TYPES, true) ||
            in_array((string)$interfaces->$name->ipaddrv6, self::UPLINK_TYPES, true);
    }

    public function performValidation($validateFullModel = false)
    {
        $messages = parent::performValidation($validateFullModel);
        $lan = array_filter(explode(',', (string)$this->lan_interfaces));
        $wan = array_filter(explode(',', (string)$this->wan_interfaces));
        foreach ($lan as $name) {
            if (self::isUplink($name)) {
                $messages->appendMessage(new Message(
                    sprintf(gettext('%s leads to the internet, so the web GUI can\'t be shown there.'), $name),
                    'lan_interfaces'
                ));
            }
        }
        foreach (array_filter(explode(',', (string)$this->vpn_networks)) as $network) {
            if (!self::isPrivateNetwork($network)) {
                $messages->appendMessage(new Message(
                    sprintf(gettext('%s is not a private network, so the web GUI can\'t be shown to it.'), $network),
                    'vpn_networks'
                ));
            }
        }
        if (array_intersect($lan, $wan)) {
            $messages->appendMessage(new Message(
                gettext('An interface can\'t be both internal and public.'),
                'wan_interfaces'
            ));
        }
        if ((int)(string)$this->gui_port === Settings::uiPort()) {
            $messages->appendMessage(new Message(gettext('CMDdy\'s own web interface uses this port.'), 'gui_port'));
        }
        return $messages;
    }
}
