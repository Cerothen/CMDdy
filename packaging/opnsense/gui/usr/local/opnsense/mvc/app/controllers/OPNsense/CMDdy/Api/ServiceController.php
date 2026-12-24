<?php

/*
 * /api/cmddy/service/{status,start,stop,restart}: runs the configd actions from
 * actions_cmddy.conf. Installed by the cmddy package.
 */

namespace OPNsense\CMDdy\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;

class ServiceController extends ApiControllerBase
{
    public function statusAction()
    {
        $out = trim((new Backend())->configdRun('cmddy status'));
        $running = strpos($out, 'is running') !== false;
        return [
            'status' => $running ? 'running' : 'stopped',
            'widget' => [
                'caption_start' => gettext('Start CMDdy'),
                'caption_stop' => gettext('Stop CMDdy'),
                'caption_restart' => gettext('Restart CMDdy'),
            ],
        ];
    }

    private function run($action)
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed', 'message' => 'POST required'];
        }
        $out = trim((new Backend())->configdRun('cmddy ' . $action));
        return ['result' => 'ok', 'message' => $out];
    }

    public function startAction()
    {
        return $this->run('start');
    }

    public function stopAction()
    {
        return $this->run('stop');
    }

    public function restartAction()
    {
        return $this->run('restart');
    }
}
