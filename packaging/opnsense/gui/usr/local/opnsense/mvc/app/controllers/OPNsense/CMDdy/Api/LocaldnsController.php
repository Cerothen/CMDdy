<?php

/*
 * /api/cmddy/localdns: which of this firewall's DNS services CMDdy's Local DNS has, and a
 * way to add one (scripts/cmddy/localdns.php). Installed by the cmddy package.
 */

namespace OPNsense\CMDdy\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Base\UserException;
use OPNsense\Core\ACL;
use OPNsense\Core\Backend;

class LocaldnsController extends ApiControllerBase
{
    private function run($command)
    {
        $data = json_decode((new Backend())->configdRun('cmddy ' . $command), true);
        return is_array($data) ? $data : ['result' => 'failed', 'error' => gettext('OPNsense could not run the command.')];
    }

    public function statusAction()
    {
        return $this->run('localdns_status');
    }

    public function addAction($service = '')
    {
        if (!$this->request->isPost() || !in_array($service, ['dnsmasq', 'unbound'], true)) {
            return ['result' => 'failed'];
        }
        /* This makes an OPNsense user with an API key. */
        $acl = new ACL();
        $user = $this->getUserName();
        if (!$acl->hasPrivilege($user, 'page-all') || $acl->hasPrivilege($user, 'user-config-readonly')) {
            throw new UserException(gettext('Only full administrators can do this.'), 'CMDdy');
        }
        return $this->run('localdns_add ' . $service);
    }
}
