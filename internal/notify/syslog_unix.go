//go:build !windows && !plan9

package notify

import (
	"context"
	"log/syslog"
	"net/http"

	nlib "github.com/nikoksr/notify"
	nsyslog "github.com/nikoksr/notify/service/syslog"
)

func init() {
	register(&Provider{Key: "syslog", Label: "Syslog", Group: "System",
		Info: "Writes to the local syslog daemon, or a remote one over UDP or TCP.",
		Fields: []Field{
			{Key: "network", Label: "Network", Type: "select", Default: "", Options: [][2]string{{"", "Local"}, {"udp", "UDP"}, {"tcp", "TCP"}}},
			{Key: "address", Label: "Address", Type: "text", Placeholder: "logs.example.com:514", Info: "Host and port of a remote syslog server; empty for local."},
			{Key: "tag", Label: "Tag", Type: "text", Default: "cmddy"},
			{Key: "severity", Label: "Severity", Type: "select", Default: "auto", Info: "Automatic uses error for outages and crashes, warning for certificates and bans.",
				Options: [][2]string{{"auto", "Automatic"}, {"err", "Error"}, {"warning", "Warning"}, {"notice", "Notice"}, {"info", "Info"}}},
		},
		build: func(_ context.Context, c map[string]string, ev Event, _ *http.Client) (nlib.Notifier, error) {
			sev := c["severity"]
			if sev == "" || sev == "auto" {
				sev = map[string]string{"high": "err", "warn": "warning", "ok": "notice", "info": "info"}[severity(ev.Kind)]
			}
			prio := map[string]syslog.Priority{"err": syslog.LOG_ERR, "warning": syslog.LOG_WARNING, "notice": syslog.LOG_NOTICE, "info": syslog.LOG_INFO}[sev]
			addr := c["address"]
			if c["network"] == "" {
				addr = ""
			}
			s, err := nsyslog.NewFromDial(c["network"], addr, prio|syslog.LOG_DAEMON, c["tag"])
			if err != nil {
				return nil, err
			}
			return closing{s}, nil
		}})
}

// closing closes the syslog connection after sending.
type closing struct{ s *nsyslog.Service }

func (c closing) Send(ctx context.Context, subject, message string) error {
	defer c.s.Close()
	return c.s.Send(ctx, subject, message)
}
