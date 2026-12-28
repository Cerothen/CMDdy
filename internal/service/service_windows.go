package service

import (
	"fmt"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/Cerothen/CMDdy/internal/logfile"
)

func isWindows() bool { return true }

// RunningAsService reports whether the Windows service manager started the program.
func RunningAsService() bool {
	ok, err := svc.IsWindowsService()
	return err == nil && ok
}

type handler struct{ fn func(stop <-chan struct{}) }

func (h handler) Execute(_ []string, r <-chan svc.ChangeRequest, s chan<- svc.Status) (bool, uint32) {
	s <- svc.Status{State: svc.StartPending}
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() { h.fn(stop); close(done) }()
	s <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case <-done:
			// CMDdy stopped by itself (for example a startup error): report it so the
			// recovery actions restart it.
			s <- svc.Status{State: svc.StopPending}
			return false, 1
		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				s <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				s <- svc.Status{State: svc.StopPending, WaitHint: 20000}
				close(stop)
				select {
				case <-done:
				case <-time.After(25 * time.Second):
				}
				return false, 0
			}
		}
	}
}

// Run runs fn under the Windows service manager until it asks the service to stop.
func Run(fn func(stop <-chan struct{})) error { return svc.Run(Name, handler{fn}) }

// Install creates, configures and starts the Windows service (LocalSystem, automatic
// start, restarted by the service manager if it stops).
func Install(o Options) error {
	if err := o.check(); err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("can't reach the service manager (run it again from an administrator prompt): %v", err)
	}
	defer m.Disconnect()
	if s, err := m.OpenService(Name); err == nil {
		s.Close()
		return fmt.Errorf("the %s service is already installed; remove it first with --uninstall-service", Name)
	}
	s, err := m.CreateService(Name, o.Exe, mgr.Config{
		DisplayName:      DisplayName,
		Description:      Description,
		StartType:        mgr.StartAutomatic,
		DelayedAutoStart: true,
	}, o.args()...)
	if err != nil {
		return fmt.Errorf("create service: %v", err)
	}
	defer s.Close()
	_ = s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 15 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 60 * time.Second},
	}, 24*60*60)
	_ = s.SetRecoveryActionsOnNonCrashFailures(true)
	if err := s.Start(); err != nil {
		return fmt.Errorf("the service was installed but did not start: %v", err)
	}
	o.printf("Installed and started the %s Windows service (%s). It starts with Windows.\n", Name, DisplayName)
	o.printf("Log: %s\n", logfile.CMDdyPath(o.DataDir))
	return nil
}

// Uninstall stops and deletes the Windows service. The data directory is kept.
func Uninstall(o Options) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("can't reach the service manager (run it again from an administrator prompt): %v", err)
	}
	defer m.Disconnect()
	s, err := m.OpenService(Name)
	if err != nil {
		return fmt.Errorf("no %s service is installed", Name)
	}
	defer s.Close()
	if st, err := s.Control(svc.Stop); err == nil {
		deadline := time.Now().Add(30 * time.Second)
		for st.State != svc.Stopped && time.Now().Before(deadline) {
			time.Sleep(500 * time.Millisecond)
			if st, err = s.Query(); err != nil {
				break
			}
		}
	} else if err != windows.ERROR_SERVICE_NOT_ACTIVE {
		o.printf("Stopping the service: %v\n", err)
	}
	if err := s.Delete(); err != nil {
		return fmt.Errorf("delete service: %v", err)
	}
	o.printf("Stopped and removed the %s service. The data directory was kept.\n", Name)
	return nil
}

// CanInstall reports why a service can't be installed here (nil when it can).
func CanInstall() error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("can't reach the service manager (run it again from an administrator prompt): %v", err)
	}
	return m.Disconnect()
}
