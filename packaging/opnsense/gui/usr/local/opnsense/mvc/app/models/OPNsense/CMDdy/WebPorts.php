<?php

/*
 * Settings of the "Web Ports" part of the CMDdy page. They take effect when
 * scripts/cmddy/webports.php applies them. Installed by the cmddy package.
 */

namespace OPNsense\CMDdy;

use OPNsense\Base\BaseModel;
use OPNsense\Base\Messages\Message;
use OPNsense\Core\Config;

class WebPorts extends BaseModel
{
    /** Address types of an interface that gets its address from a provider. */
    const UPLINK_TYPES = ['dhcp', 'ppp', 'pppoe', 'pptp', 'l2tp', 'dhcp6', 'slaac', '6rd', '6to4'];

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
