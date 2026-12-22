package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// The service runs as the built-in low-privilege LocalService account.
const winAccount = `NT AUTHORITY\LocalService`

func winBin() string {
	dir := os.Getenv("ProgramFiles")
	if dir == "" {
		dir = `C:\Program Files`
	}
	return filepath.Join(dir, "cmddy-port-agent", "cmddy-port-agent.exe")
}

func systemConfig() string {
	dir := os.Getenv("ProgramData")
	if dir == "" {
		dir = `C:\ProgramData`
	}
	return filepath.Join(dir, "cmddy-port-agent", "config.json")
}

// secureConfig lets only administrators, SYSTEM and LocalService (read) open the config.
func secureConfig() error {
	out, err := exec.Command("icacls", filepath.Dir(systemConfig()), "/inheritance:r", "/grant:r",
		"*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "*S-1-5-19:(OI)(CI)R").CombinedOutput()
	if err != nil {
		return fmt.Errorf("protect the config folder: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

var rePortArg = regexp.MustCompile(`--port[ =](\d+)`)

// installService installs or updates the Windows service. Updating stops the service,
// waits for the old program file to be released, replaces it and starts it again.
func installService(port int, config string, yes bool) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("open the service manager (run as Administrator): %w", err)
	}
	defer m.Disconnect()
	dst := winBin()
	s, err := m.OpenService(serviceName)
	keep := 0
	if err == nil {
		defer s.Close()
		if err := confirm("cmddy-port-agent is already installed. Replace it?", yes); err != nil {
			return err
		}
		if cfg, err := s.Config(); err == nil {
			if mm := rePortArg.FindStringSubmatch(cfg.BinaryPathName); mm != nil {
				keep, _ = strconv.Atoi(mm[1])
			}
		}
		if err := stopService(s); err != nil {
			return err
		}
	}
	useConfig, err := installConfig(config)
	if err != nil {
		return err
	}
	if useConfig {
		if err := secureConfig(); err != nil {
			return err
		}
	}
	if err := replaceFile(dst); err != nil {
		return err
	}
	args := serviceArgs(port, keep, useConfig)
	if s == nil {
		s, err = m.CreateService(serviceName, dst, mgr.Config{
			DisplayName:      "CMDdy port tunnel agent",
			Description:      "Opens ports for CMDdy and sends them through a WireGuard tunnel.",
			StartType:        mgr.StartAutomatic,
			ServiceStartName: winAccount,
		}, args...)
		if err != nil {
			return fmt.Errorf("create the service: %w", err)
		}
		defer s.Close()
	} else {
		cfg, err := s.Config()
		if err != nil {
			return err
		}
		cfg.BinaryPathName = syscallQuote(dst, args)
		cfg.ServiceStartName = winAccount
		cfg.StartType = mgr.StartAutomatic
		if err := s.UpdateConfig(cfg); err != nil {
			return fmt.Errorf("update the service: %w", err)
		}
	}
	_ = exec.Command("netsh", "advfirewall", "firewall", "delete", "rule", "name=cmddy-port-agent").Run()
	_ = exec.Command("netsh", "advfirewall", "firewall", "add", "rule", "name=cmddy-port-agent", "dir=in", "action=allow", "program="+dst, "enable=yes").Run()
	if err := s.Start(); err != nil {
		return fmt.Errorf("start the service: %w", err)
	}
	fmt.Printf("Installed %s as the %s service (account %s).\n", dst, serviceName, winAccount)
	return nil
}

func syscallQuote(exe string, args []string) string {
	s := `"` + exe + `"`
	for _, a := range args {
		if strings.Contains(a, " ") {
			a = `"` + a + `"`
		}
		s += " " + a
	}
	return s
}

func stopService(s *mgr.Service) error {
	st, err := s.Query()
	if err != nil {
		return err
	}
	if st.State != svc.Stopped {
		if _, err := s.Control(svc.Stop); err != nil && st.State == svc.Running {
			return fmt.Errorf("stop the service: %w", err)
		}
	}
	for i := 0; i < 60; i++ {
		if st, err = s.Query(); err != nil || st.State == svc.Stopped {
			return nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	return errors.New("the service did not stop within 30 seconds")
}

// replaceFile copies this program to dst, retrying while the old file is still locked.
func replaceFile(dst string) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if a, _ := filepath.Abs(self); a == dst {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	tmp := dst + ".new"
	if err := copyFile(self, tmp); err != nil {
		return err
	}
	var last error
	for i := 0; i < 60; i++ {
		_ = os.Remove(dst)
		if last = os.Rename(tmp, dst); last == nil {
			return nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	_ = os.Remove(tmp)
	return fmt.Errorf("replace %s (still in use?): %w", dst, last)
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

func uninstallService() error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("open the service manager (run as Administrator): %w", err)
	}
	defer m.Disconnect()
	if s, err := m.OpenService(serviceName); err == nil {
		_ = stopService(s)
		_ = s.Delete()
		s.Close()
	}
	_ = exec.Command("netsh", "advfirewall", "firewall", "delete", "rule", "name=cmddy-port-agent").Run()
	_ = os.RemoveAll(filepath.Dir(winBin()))
	_ = os.RemoveAll(filepath.Dir(systemConfig()))
	fmt.Println("Removed the cmddy-port-agent service, program and config.")
	return nil
}

type winService struct {
	src  source
	port int
}

func (w *winService) Execute(_ []string, r <-chan svc.ChangeRequest, st chan<- svc.Status) (bool, uint32) {
	st <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- runAgent(ctx, w.src, w.port) }()
	st <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				st <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				st <- svc.Status{State: svc.StopPending}
				cancel()
				<-done
				return false, 0
			}
		case err := <-done:
			if err != nil {
				return false, 1
			}
			return false, 0
		}
	}
}

// runService runs the agent under the Windows service manager when it started it.
func runService(src source, port int) (bool, error) {
	is, err := svc.IsWindowsService()
	if err != nil || !is {
		return false, nil
	}
	return true, svc.Run(serviceName, &winService{src: src, port: port})
}
