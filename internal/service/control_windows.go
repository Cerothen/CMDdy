package service

import (
	"fmt"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

func open() (*mgr.Mgr, *mgr.Service, error) {
	m, err := mgr.Connect()
	if err != nil {
		return nil, nil, fmt.Errorf("can't reach the service manager (run it again from an administrator prompt): %v", err)
	}
	s, err := m.OpenService(Name)
	if err != nil {
		_ = m.Disconnect()
		return nil, nil, fmt.Errorf("no %s service is installed", Name)
	}
	return m, s, nil
}

// Installed reports whether the CMDdy Windows service exists.
func Installed() bool {
	m, s, err := open()
	if err != nil {
		return false
	}
	s.Close()
	_ = m.Disconnect()
	return true
}

// Stop stops the service and waits (up to 30 s) until it has stopped.
func Stop() error {
	m, s, err := open()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	defer s.Close()
	st, err := s.Control(svc.Stop)
	if err == windows.ERROR_SERVICE_NOT_ACTIVE {
		return nil
	}
	if err != nil {
		return err
	}
	deadline := time.Now().Add(30 * time.Second)
	for st.State != svc.Stopped && time.Now().Before(deadline) {
		time.Sleep(500 * time.Millisecond)
		if st, err = s.Query(); err != nil {
			return err
		}
	}
	return nil
}

// Start starts the service.
func Start() error {
	m, s, err := open()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	defer s.Close()
	return s.Start()
}
