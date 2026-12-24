<?php

/*
 * /api/cmddy/stats/dashboard: CMDdy's global statistics for the CMDdy page and the
 * dashboard widget (scripts/cmddy/stats.php). Installed by the cmddy package.
 */

namespace OPNsense\CMDdy\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;

class StatsController extends ApiControllerBase
{
    public function dashboardAction()
    {
        $data = json_decode((new Backend())->configdRun('cmddy stats'), true);
        return is_array($data) ? $data : ['running' => false, 'error' => gettext('Could not read the statistics.')];
    }
}
