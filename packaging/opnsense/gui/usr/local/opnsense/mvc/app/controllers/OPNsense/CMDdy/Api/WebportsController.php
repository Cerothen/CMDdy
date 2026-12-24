<?php

/*
 * /api/cmddy/webports: get and set the web port settings, apply them ("on"), undo them
 * ("off") and report how the last switch went. The switch restarts the web GUI, so it runs
 * in the background (scripts/cmddy/webports.php). Installed by the cmddy package.
 */

namespace OPNsense\CMDdy\Api;

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\Base\UserException;
use OPNsense\Core\ACL;
use OPNsense\Core\Backend;

class WebportsController extends ApiMutableModelControllerBase
{
    protected static $internalModelName = 'webports';
    protected static $internalModelClass = 'OPNsense\CMDdy\WebPorts';

    /**
     * These settings move the web GUI and open the firewall: full administrators only.
     * (OPNsense has its own check for this, but not in 25.7.)
     */
    private function requireAdmin()
    {
        $acl = new ACL();
        $user = $this->getUserName();
        if (!$acl->hasPrivilege($user, 'page-all') || $acl->hasPrivilege($user, 'user-config-readonly')) {
            throw new UserException(gettext('Only full administrators can change the web ports.'), 'CMDdy');
        }
    }

    protected function setActionHook()
    {
        $this->requireAdmin();
    }

    private function run($action)
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed'];
        }
        $this->requireAdmin();
        (new Backend())->configdRun('cmddy webports ' . $action, true);
        return ['result' => 'ok'];
    }

    public function onAction()
    {
        return $this->run('on');
    }

    public function offAction()
    {
        return $this->run('off');
    }

    public function statusAction()
    {
        $status = json_decode((new Backend())->configdRun('cmddy webports_status'), true);
        return is_array($status) ? $status : ['active' => false, 'state' => ''];
    }
}
