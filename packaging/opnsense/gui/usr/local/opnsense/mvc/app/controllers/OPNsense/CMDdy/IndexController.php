<?php

/*
 * CMDdy page under Services: service status and controls, and a link to the CMDdy web UI.
 * Installed by the cmddy package.
 */

namespace OPNsense\CMDdy;

class IndexController extends \OPNsense\Base\IndexController
{
    public function indexAction()
    {
        $this->view->cmddyPort = Settings::uiPort();
        $this->view->cmddyHTTPS = Settings::uiHTTPS();
        $this->view->formWebports = $this->getForm('webports');
        $this->view->pick('OPNsense/CMDdy/index');
    }
}
