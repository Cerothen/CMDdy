// Command cmddy-port-agent is CMDdy's port tunnel agent. It runs on a host with a public
// address, opens the ports CMDdy asks for and sends what arrives to CMDdy through a
// userspace WireGuard tunnel (no TUN device or root needed for the tunnel itself) or over
// the WebSocket CMDdy opened.
//
// With --stdin CMDdy starts it over SSH for one connection and passes the settings on
// standard input; it exits when the SSH session ends. Without --stdin it is an installed
// agent that CMDdy controls over SSH inside the tunnel. Its keys are compiled in (one
// CMDdy) or come from a config file (--config), which can hold several CMDdy instances:
// each gets its own WireGuard interface or WebSocket on the shared port, and web traffic is
// sent to the one serving the hostname.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/netip"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/term"

	"github.com/Cerothen/CMDdy/internal/portagent"
)

// Set at build time: version with -ldflags "-X main.version=...", embedded (this agent's
// settings) by a source file CMDdy adds to the build.
var (
	version  = "dev"
	embedded = ""
)

const serviceName = "cmddy-port-agent"

func main() {
	stdin := flag.Bool("stdin", false, "read the settings from standard input and run until it closes (started by CMDdy over SSH)")
	config := flag.String("config", "", "config file for one or more CMDdy instances (default for --import, --list and --remove: the installed service's)")
	imp := flag.String("import", "", "add the tunnel.json exported by a CMDdy to the config file, or update it there; creates the config file if it does not exist")
	remove := flag.String("remove", "", "remove a tunnel from the config file by name")
	list := flag.Bool("list", false, "list the tunnels in the config file")
	port := flag.Int("port", 0, "port CMDdy connects to: UDP for WireGuard, TCP for WebSocket (default: CMDDY_WG_PORT, else the port set in CMDdy)")
	install := flag.Bool("install", false, "install or update the agent as a system service")
	uninstall := flag.Bool("uninstall", false, "remove the service, the installed program and the cmddyagent user")
	yes := flag.Bool("y", false, "with --install: replace an existing install without asking")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	log.SetFlags(log.LstdFlags)

	err := checkArgs(flag.Args())
	switch {
	case err != nil:
	case *showVersion:
		fmt.Printf("cmddy-port-agent %s %s/%s\n", version, runtime.GOOS, runtime.GOARCH)
		return
	case *uninstall:
		err = uninstallService()
	case *imp != "" || *remove != "" || *list:
		p, _ := explicitPort(*port)
		if err = editConfig(configPath(*config), *imp, *remove, *list, p); err == nil && *install {
			err = installWith(configPath(*config), *port, *yes)
		}
	case *install:
		err = installWith(*config, *port, *yes)
	case *stdin:
		err = runStdin()
	default:
		src, cerr := loadSource(*config)
		if cerr != nil {
			err = cerr
			break
		}
		p, set := explicitPort(*port)
		if !set {
			p = src.file.Port
		}
		var ran bool
		if ran, err = runService(src, p); !ran {
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			err = runAgent(ctx, src, p)
			stop()
		}
	}
	if err != nil {
		log.Printf("error: %v", err)
		os.Exit(1)
	}
}

// checkArgs refuses words that belong to no option: they would be ignored, along with every
// option after them.
func checkArgs(args []string) error {
	if len(args) == 0 {
		return nil
	}
	return fmt.Errorf("%q belongs to no option (to add a tunnel use --import FILE); see -h", args[0])
}

// explicitPort applies --port, then CMDDY_WG_PORT.
func explicitPort(flagPort int) (int, bool) {
	if flagPort > 0 && flagPort <= 65535 {
		return flagPort, true
	}
	if v, err := strconv.Atoi(strings.TrimSpace(os.Getenv("CMDDY_WG_PORT"))); err == nil && v > 0 && v <= 65535 {
		return v, true
	}
	return 0, false
}

var errAborted = errors.New("cancelled: the existing install was kept")

// confirm asks a yes/no question on the terminal; without one it needs -y.
func confirm(q string, yes bool) error {
	if yes {
		return nil
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return errors.New(q + " Run again with -y to confirm (no terminal to ask on)")
	}
	fmt.Print(q + " [y/N] ")
	ans, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	if a := strings.ToLower(strings.TrimSpace(ans)); a == "y" || a == "yes" {
		return nil
	}
	return errAborted
}

// emit writes one event line for CMDdy.
func emit(w io.Writer, e portagent.Event) {
	b, _ := json.Marshal(e)
	_, _ = w.Write(append(b, '\n'))
}

// runStdin is the SSH-controlled mode: settings on stdin, events on stdout, logs on stderr.
func runStdin() error {
	log.SetOutput(os.Stderr)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	dec := json.NewDecoder(os.Stdin)
	var spec portagent.Spec
	if err := dec.Decode(&spec); err != nil {
		emit(os.Stdout, portagent.Event{Event: "error", Error: "read settings: " + err.Error()})
		return err
	}
	addr, err1 := netip.ParseAddr(spec.Address)
	peer, err2 := netip.ParseAddr(spec.PeerIP)
	if err := errors.Join(err1, err2); err != nil {
		emit(os.Stdout, portagent.Event{Event: "error", Error: err.Error()})
		return err
	}
	if spec.Port <= 0 || spec.Port > 65535 || !portagent.UDPPortFree(spec.Port) {
		err := fmt.Errorf("UDP port %d is not available for WireGuard", spec.Port)
		emit(os.Stdout, portagent.Event{Event: "error", Error: err.Error()})
		return err
	}
	tun, err := portagent.Open(spec.PrivateKey, addr, spec.Port, []portagent.Peer{{PublicKey: spec.PeerKey, Address: peer}}, log.Printf)
	if err != nil {
		emit(os.Stdout, portagent.Event{Event: "error", Error: fmt.Sprintf("open WireGuard on UDP port %d: %v", spec.Port, err)})
		return err
	}
	defer tun.Close()
	emit(os.Stdout, portagent.Event{Event: "ready", Version: version, OS: runtime.GOOS + "/" + runtime.GOARCH, WGPort: tun.Port})
	fw := &portagent.Forwarder{Logf: log.Printf}
	defer fw.Stop()
	emit(os.Stdout, portagent.Event{Event: "forwards", Forwards: fw.Set(&portagent.Client{Dial: tun.Dialer(peer)}, spec.Forwards)})
	// The session ending (stdin closing) stops the agent.
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, dec.Buffered())
		_, _ = io.Copy(io.Discard, os.Stdin)
		close(done)
	}()
	select {
	case <-ctx.Done():
	case <-done:
	}
	return nil
}
