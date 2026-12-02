package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"

	"github.com/Cerothen/CMDdy/internal/service"
	"github.com/Cerothen/CMDdy/internal/updater"
)

// updateCommand implements "cmddy --update": it finds the newest release (or the
// release tag "to"), stops the CMDdy service, installs the release the way CMDdy was
// installed (package manager or executable replacement) and starts the service again.
func updateCommand(to string, pre bool) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if real, err := filepath.EvalSymlinks(exe); err == nil {
		exe = real
	}
	in := updater.Detect(exe)
	if !in.SelfUpdate {
		return fmt.Errorf("can't update: %s", in.Reason)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	c := &http.Client{Timeout: 10 * time.Minute}
	ua := "CMDdy/" + version + " (update)"
	rels, err := updater.FetchReleases(ctx, c, updater.DefaultAPI, ua)
	if err != nil {
		return err
	}
	var rel *updater.Release
	if to != "" {
		for i := range rels {
			if rels[i].Tag == to {
				rel = &rels[i]
			}
		}
		if rel == nil {
			return fmt.Errorf("release %s not found", to)
		}
	} else if rel = updater.Newest(rels, pre); rel == nil {
		return fmt.Errorf("no release found")
	}
	if updater.Valid(version) && updater.Compare(rel.Tag, version) == 0 {
		fmt.Printf("CMDdy %s is already installed.\n", version)
		return nil
	}
	if to == "" && updater.Valid(version) && updater.Compare(rel.Tag, version) < 0 {
		fmt.Printf("CMDdy %s is up to date (newest release: %s).\n", version, rel.Tag)
		return nil
	}
	if updater.Valid(version) && updater.Compare(rel.Tag, version) < 0 {
		fmt.Printf("Note: %s is older than %s. Downgrading is not supported and may break things.\n", rel.Tag, version)
	}
	fmt.Printf("Updating CMDdy %s to %s (%s install).\n", version, rel.Tag, in.Kind)

	// Download and check everything before the service stops.
	var pkgFile string
	var bin []byte
	if in.Kind == updater.KindPackage {
		dir, err := os.MkdirTemp("", "cmddy-update-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(dir)
		if pkgFile, err = updater.DownloadPackage(ctx, c, rel, in.Manager, runtime.GOARCH, dir, ua); err != nil {
			return err
		}
		if err = updater.VerifyPackageName(in.Manager, pkgFile); err != nil {
			return err
		}
	} else if bin, err = updater.Download(ctx, c, rel, runtime.GOOS, runtime.GOARCH, ua); err != nil {
		return err
	}

	running := false
	if service.Installed() {
		fmt.Println("Stopping the CMDdy service.")
		if err := service.Stop(); err != nil {
			if !updater.CanAdminister() {
				return fmt.Errorf("CMDdy lacks the permission to stop its service (run it again with sudo or as an administrator): %v", err)
			}
			fmt.Println("Note:", err)
		} else {
			running = true
		}
	}
	if pkgFile != "" {
		argv := updater.InstallCommand(in.Manager, pkgFile)
		cmd := exec.Command(argv[0], argv[1:]...)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		err = cmd.Run()
	} else {
		err = updater.Replace(exe, bin, rel.Tag)
	}
	if running {
		fmt.Println("Starting the CMDdy service.")
		if serr := service.Start(); serr != nil {
			fmt.Fprintln(os.Stderr, "Starting the service:", serr)
		}
	}
	if err != nil {
		return fmt.Errorf("installing %s: %v", rel.Tag, err)
	}
	fmt.Printf("Updated CMDdy to %s.\n", rel.Tag)
	return nil
}

// applyUpdateRequest implements "cmddy --apply-update-request", the package's root
// update helper: it takes the release tag CMDdy wrote to the spool folder and installs
// that release with updateCommand, which fetches the release and its SHA256SUMS from
// GitHub itself (nothing but the tag comes from CMDdy), checks the package name, installs
// it and restarts the service. The outcome is written to the status folder for CMDdy.
func applyUpdateRequest() error {
	if os.Geteuid() != 0 {
		return errors.New("--apply-update-request must run as root (the cmddy-update service or cron job runs it)")
	}
	unlock, err := updater.LockHelper(updater.StatusDir)
	if errors.Is(err, updater.ErrHelperBusy) {
		return nil
	}
	if err != nil {
		return err
	}
	defer unlock()
	tag, err := updater.TakeRequest(updater.SpoolDir)
	if errors.Is(err, updater.ErrNoRequest) {
		return nil
	}
	report := func(state string, err error) {
		st := updater.HelperStatus{Tag: tag, State: state, At: time.Now()}
		if err != nil {
			st.Error = err.Error()
		}
		if werr := updater.WriteStatus(updater.StatusDir, st); werr != nil {
			fmt.Fprintln(os.Stderr, "Writing the update status:", werr)
		}
	}
	if err != nil {
		report(updater.HelperFailed, err)
		return err
	}
	report(updater.HelperRunning, nil)
	if err := updateCommand(tag, false); err != nil {
		report(updater.HelperFailed, err)
		return err
	}
	report(updater.HelperDone, nil)
	return nil
}
