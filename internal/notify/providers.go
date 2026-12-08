package notify

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	nlib "github.com/nikoksr/notify"
	"github.com/nikoksr/notify/service/amazonses"
	"github.com/nikoksr/notify/service/amazonsns"
	"github.com/nikoksr/notify/service/bark"
	"github.com/nikoksr/notify/service/dingding"
	"github.com/nikoksr/notify/service/discord"
	nhttp "github.com/nikoksr/notify/service/http"
	"github.com/nikoksr/notify/service/lark"
	"github.com/nikoksr/notify/service/line"
	"github.com/nikoksr/notify/service/mail"
	"github.com/nikoksr/notify/service/mailgun"
	"github.com/nikoksr/notify/service/mailtrap"
	"github.com/nikoksr/notify/service/matrix"
	"github.com/nikoksr/notify/service/mattermost"
	"github.com/nikoksr/notify/service/msteams"
	"github.com/nikoksr/notify/service/pagerduty"
	"github.com/nikoksr/notify/service/plivo"
	"github.com/nikoksr/notify/service/pushbullet"
	"github.com/nikoksr/notify/service/pushover"
	"github.com/nikoksr/notify/service/reddit"
	"github.com/nikoksr/notify/service/rocketchat"
	"github.com/nikoksr/notify/service/sendgrid"
	"github.com/nikoksr/notify/service/slack"
	"github.com/nikoksr/notify/service/telegram"
	"github.com/nikoksr/notify/service/textmagic"
	"github.com/nikoksr/notify/service/twilio"
	"github.com/nikoksr/notify/service/twitter"
	"github.com/nikoksr/notify/service/viber"
	"github.com/nikoksr/notify/service/webpush"
	"maunium.net/go/mautrix/id"

	"github.com/Cerothen/CMDdy/internal/models"
)

// Field is one setting of a provider, rendered by the web UI.
type Field struct {
	Key         string      `json:"key"`
	Label       string      `json:"label"`
	Type        string      `json:"type"` // text, password, number, select, textarea, url, email, tel
	Required    bool        `json:"required,omitempty"`
	Placeholder string      `json:"placeholder,omitempty"`
	Info        string      `json:"info,omitempty"`
	Default     string      `json:"default,omitempty"`
	Options     [][2]string `json:"options,omitempty"` // value, label
	// V is a validator.js rule for the UI (data-v), e.g. "isURL".
	V string `json:"v,omitempty"`
	// List is how a field holds several values: "comma" or "lines".
	List string `json:"list,omitempty"`
}

// Secret reports whether the field holds a secret (masked in API responses).
func (f Field) Secret() bool { return f.Type == "password" || f.Key == "headers" }

// Builder makes the notify service that delivers ev with the channel's settings.
type Builder func(ctx context.Context, cfg map[string]string, ev Event, client *http.Client) (nlib.Notifier, error)

// Provider is a notification service a channel can use.
type Provider struct {
	Key    string  `json:"key"`
	Label  string  `json:"label"`
	Group  string  `json:"group"`
	Info   string  `json:"info,omitempty"`
	Fields []Field `json:"fields"`
	build  Builder
}

var providers = map[string]*Provider{}

func register(p *Provider) { providers[p.Key] = p }

// Providers returns every provider, grouped and sorted for display.
func Providers() []*Provider {
	out := make([]*Provider, 0, len(providers))
	for _, p := range providers {
		out = append(out, p)
	}
	order := map[string]int{"Webhooks": 0, "Chat": 1, "Push": 2, "Email": 3, "SMS": 4, "Incidents": 5, "Social": 6, "System": 7}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Group != out[j].Group {
			return order[out[i].Group] < order[out[j].Group]
		}
		return out[i].Label < out[j].Label
	})
	return out
}

// ProviderByKey returns a provider, or nil.
func ProviderByKey(key string) *Provider { return providers[key] }

// Validate checks that a channel's required fields are set and drops unknown ones.
func Validate(c *models.NotifyChannel) error {
	p := providers[c.Provider]
	if p == nil {
		return fmt.Errorf("unknown provider %q", c.Provider)
	}
	clean := map[string]string{}
	for _, f := range p.Fields {
		v := strings.TrimSpace(c.Config[f.Key])
		if f.Type == "password" || f.Type == "textarea" {
			v = c.Config[f.Key] // keep secrets and multi-line text as typed
		}
		if v == "" {
			v = f.Default
		}
		if f.Required && strings.TrimSpace(v) == "" {
			return fmt.Errorf("%s: %s is required", nameOr(c.Name, p.Label), f.Label)
		}
		if v != "" && f.Type == "url" {
			if u, err := url.Parse(strings.TrimSpace(v)); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				return fmt.Errorf("%s: %s must be an http:// or https:// URL", nameOr(c.Name, p.Label), f.Label)
			}
		}
		if v != "" && f.Type == "number" {
			if _, err := strconv.Atoi(strings.TrimSpace(v)); err != nil {
				return fmt.Errorf("%s: %s must be a number", nameOr(c.Name, p.Label), f.Label)
			}
		}
		if v != "" && len(f.Options) > 0 {
			ok := false
			for _, o := range f.Options {
				ok = ok || o[0] == v
			}
			if !ok {
				return fmt.Errorf("%s: %s has an unknown value %q", nameOr(c.Name, p.Label), f.Label, v)
			}
		}
		if v != "" {
			clean[f.Key] = v
		}
	}
	c.Config = clean
	if c.Name == "" {
		c.Name = p.Label
	}
	return nil
}

func nameOr(name, def string) string {
	if name != "" {
		return name
	}
	return def
}

// splitList splits a list of recipients on commas and new lines.
func splitList(s string) []string {
	var out []string
	for _, line := range strings.Split(strings.ReplaceAll(s, "\r", ""), "\n") {
		for _, v := range strings.Split(line, ",") {
			if v = strings.TrimSpace(v); v != "" {
				out = append(out, v)
			}
		}
	}
	return out
}

// passthrough sends payloads built as bytes unchanged.
type passthrough struct{}

func (passthrough) Marshal(_ string, payload any) ([]byte, error) {
	switch p := payload.(type) {
	case []byte:
		return p, nil
	case string:
		return []byte(p), nil
	}
	return json.Marshal(payload)
}

// webhook returns a notify HTTP service for one request.
func webhook(client *http.Client, method, target, ctype string, header http.Header, body []byte) nlib.Notifier {
	s := nhttp.New()
	s.WithClient(client)
	s.Serializer = passthrough{}
	if header == nil {
		header = http.Header{}
	}
	s.AddReceivers(&nhttp.Webhook{URL: target, Method: method, ContentType: ctype, Header: header,
		BuildPayload: func(string, string) any { return body }})
	return s
}

const (
	userList  = "One per line or comma separated."
	jsonCType = "application/json"
)

func f(key, label, typ string, req bool, ph, info string) Field {
	return Field{Key: key, Label: label, Type: typ, Required: req, Placeholder: ph, Info: info}
}

func list(key, label, ph, info string) Field {
	return Field{Key: key, Label: label, Type: "textarea", Required: true, Placeholder: ph, Info: strings.TrimSpace(info + " " + userList), List: "lines"}
}

// severity sorts an event kind into high, ok, warn or info.
func severity(kind string) string {
	switch {
	case strings.HasSuffix(kind, "_down"), kind == models.NotifyCaddyCrash, kind == models.NotifyApplyFailed, kind == models.NotifyErrorSpike:
		return "high"
	case strings.HasSuffix(kind, "_up"):
		return "ok"
	case kind == models.NotifyCertExpiry, kind == models.NotifyNewBan, kind == models.NotifyConfigDrift, kind == models.NotifyTunnel:
		return "warn"
	}
	return "info"
}

// rawVars fills {title}, {message}, {kind}, {time} and {source} in a raw request; esc
// escapes each value for the place it goes (JSON string, URL query, plain text).
func rawVars(s string, ev Event, esc func(string) string) string {
	return strings.NewReplacer("{title}", esc(ev.Title), "{message}", esc(ev.Message), "{kind}", esc(ev.Kind),
		"{time}", esc(ev.Time.UTC().Format(time.RFC3339)), "{source}", esc("cmddy")).Replace(s)
}

// jsonEsc escapes s as the content of a JSON string (without the quotes).
func jsonEsc(s string) string {
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s)
	out := strings.TrimSpace(b.String())
	return out[1 : len(out)-1]
}

func init() {
	// ---------- Webhooks ----------
	register(&Provider{Key: "webhook", Label: "Webhook (JSON)", Group: "Webhooks",
		Info: `Sends {"kind","title","message","time","source"} as a JSON POST. Works with Home Assistant, n8n, Gotify proxies and similar.`,
		Fields: []Field{
			{Key: "url", Label: "URL", Type: "url", Required: true, Placeholder: "https://example.com/hooks/cmddy", V: "isURL"},
			f("authorization", "Authorization Header", "password", false, "Bearer abc123", "Sent as the Authorization header. Optional."),
		},
		build: func(_ context.Context, c map[string]string, ev Event, client *http.Client) (nlib.Notifier, error) {
			body, _ := json.Marshal(map[string]any{"kind": ev.Kind, "title": ev.Title, "message": ev.Message,
				"time": ev.Time.UTC().Format(time.RFC3339), "source": "cmddy"})
			h := http.Header{}
			if c["authorization"] != "" {
				h.Set("Authorization", c["authorization"])
			}
			return webhook(client, http.MethodPost, c["url"], jsonCType, h, body), nil
		}})
	register(&Provider{Key: "raw", Label: "Raw HTTP Request", Group: "Webhooks",
		Info: "Any HTTP API: you set the method, headers and body. Variables: {title}, {message}, {kind}, {time}, {source}.",
		Fields: []Field{
			{Key: "url", Label: "URL", Type: "url", Required: true, Placeholder: "https://api.example.com/alerts?text={title}", V: "isURL",
				Info: "Variables in the URL are URL-encoded."},
			{Key: "method", Label: "Method", Type: "select", Default: "POST", Options: [][2]string{{"POST", "POST"}, {"PUT", "PUT"}, {"PATCH", "PATCH"}, {"GET", "GET"}}},
			{Key: "content_type", Label: "Content Type", Type: "text", Default: jsonCType, Placeholder: jsonCType,
				Info: "With a JSON content type, variables in the body are escaped as JSON string content."},
			{Key: "headers", Label: "Headers", Type: "textarea", Placeholder: "Authorization: Bearer abc123\nX-Priority: 5", Info: "One \"Name: value\" per line. Stored encrypted."},
			{Key: "body", Label: "Body", Type: "textarea", Default: `{"title":"{title}","message":"{message}","kind":"{kind}"}`,
				Info: "Request body with variables: {title}, {message}, {kind}, {time} (RFC 3339, UTC), {source}. Ignored for GET."},
		},
		build: func(_ context.Context, c map[string]string, ev Event, client *http.Client) (nlib.Notifier, error) {
			ctype := c["content_type"]
			esc := func(s string) string { return s }
			if strings.Contains(ctype, "json") {
				esc = jsonEsc
			}
			h := http.Header{}
			for _, line := range strings.Split(c["headers"], "\n") {
				if k, v, ok := strings.Cut(line, ":"); ok && strings.TrimSpace(k) != "" {
					h.Add(strings.TrimSpace(k), strings.TrimSpace(v))
				}
			}
			var body []byte
			method := c["method"]
			if method != http.MethodGet {
				body = []byte(rawVars(c["body"], ev, esc))
			}
			return webhook(client, method, rawVars(c["url"], ev, url.QueryEscape), ctype, h, body), nil
		}})
	register(&Provider{Key: "ntfy", Label: "ntfy", Group: "Push",
		Fields: []Field{
			{Key: "url", Label: "Topic URL", Type: "url", Required: true, Placeholder: "https://ntfy.sh/my-cmddy-alerts", V: "isURL"},
			f("token", "Access Token", "password", false, "tk_...", "Optional. A token, or a full Authorization value such as \"Basic ...\"."),
			{Key: "priority", Label: "Priority", Type: "select", Default: "auto", Info: "Automatic uses high for outages and crashes, low for bans.",
				Options: [][2]string{{"auto", "Automatic"}, {"min", "Min"}, {"low", "Low"}, {"default", "Default"}, {"high", "High"}, {"max", "Max"}}},
		},
		build: func(_ context.Context, c map[string]string, ev Event, client *http.Client) (nlib.Notifier, error) {
			prio, tags := "default", "information_source"
			switch severity(ev.Kind) {
			case "high":
				prio, tags = "high", "rotating_light"
			case "ok":
				tags = "white_check_mark"
			case "warn":
				tags = "warning"
			}
			if ev.Kind == models.NotifyNewBan {
				prio, tags = "low", "no_entry"
			}
			if p := c["priority"]; p != "" && p != "auto" {
				prio = p
			}
			h := http.Header{}
			h.Set("Title", strings.NewReplacer("\r", " ", "\n", " ").Replace(ev.Title))
			h.Set("Priority", prio)
			h.Set("Tags", tags)
			if t := c["token"]; t != "" {
				if !strings.Contains(t, " ") {
					t = "Bearer " + t
				}
				h.Set("Authorization", t)
			}
			return webhook(client, http.MethodPost, c["url"], "text/plain; charset=utf-8", h, []byte(ev.Message)), nil
		}})
	register(&Provider{Key: "discord_webhook", Label: "Discord Webhook", Group: "Chat",
		Info:   "Discord channel settings > Integrations > Webhooks > New Webhook > Copy Webhook URL.",
		Fields: []Field{{Key: "url", Label: "Webhook URL", Type: "url", Required: true, Placeholder: "https://discord.com/api/webhooks/...", V: "isURL"}},
		build: func(_ context.Context, c map[string]string, ev Event, client *http.Client) (nlib.Notifier, error) {
			color := map[string]int{"high": 0xdc3c3d, "ok": 0x0aac23, "warn": 0xf18a59, "info": 0x338ced}[severity(ev.Kind)]
			body, _ := json.Marshal(map[string]any{"username": "CMDdy", "embeds": []map[string]any{{
				"title": ev.Title, "description": ev.Message, "color": color, "timestamp": ev.Time.UTC().Format(time.RFC3339)}}})
			return webhook(client, http.MethodPost, c["url"], jsonCType, nil, body), nil
		}})

	// ---------- Chat ----------
	register(&Provider{Key: "discord", Label: "Discord Bot", Group: "Chat",
		Fields: []Field{f("bot_token", "Bot Token", "password", true, "", "From the Discord developer portal; the bot must be in the server."),
			list("channel_ids", "Channel IDs", "123456789012345678", "")},
		build: func(_ context.Context, c map[string]string, _ Event, _ *http.Client) (nlib.Notifier, error) {
			d := discord.New()
			if err := d.AuthenticateWithBotToken(c["bot_token"]); err != nil {
				return nil, err
			}
			d.AddReceivers(splitList(c["channel_ids"])...)
			return d, nil
		}})
	register(&Provider{Key: "slack", Label: "Slack", Group: "Chat",
		Fields: []Field{f("token", "Bot Token", "password", true, "xoxb-...", "A Slack app bot token with chat:write."),
			list("channel_ids", "Channel IDs", "C0123456789", "")},
		build: func(_ context.Context, c map[string]string, _ Event, _ *http.Client) (nlib.Notifier, error) {
			s := slack.New(c["token"])
			s.AddReceivers(splitList(c["channel_ids"])...)
			return s, nil
		}})
	register(&Provider{Key: "telegram", Label: "Telegram", Group: "Chat",
		Fields: []Field{f("bot_token", "Bot Token", "password", true, "123456:ABC-DEF...", "From @BotFather."),
			list("chat_ids", "Chat IDs", "-1001234567890", "Numeric chat IDs.")},
		build: func(_ context.Context, c map[string]string, _ Event, _ *http.Client) (nlib.Notifier, error) {
			t, err := telegram.New(c["bot_token"])
			if err != nil {
				return nil, err
			}
			for _, s := range splitList(c["chat_ids"]) {
				n, err := strconv.ParseInt(s, 10, 64)
				if err != nil {
					return nil, fmt.Errorf("chat ID %q is not a number", s)
				}
				t.AddReceivers(n)
			}
			return htmlEscaped{t}, nil
		}})
	register(&Provider{Key: "msteams", Label: "Microsoft Teams", Group: "Chat",
		Fields: []Field{list("webhook_urls", "Webhook URLs", "https://example.webhook.office.com/...", "Incoming webhook or Workflows URLs.")},
		build: func(_ context.Context, c map[string]string, _ Event, _ *http.Client) (nlib.Notifier, error) {
			m := msteams.New()
			m.AddReceivers(splitList(c["webhook_urls"])...)
			return m, nil
		}})
	register(&Provider{Key: "mattermost", Label: "Mattermost", Group: "Chat",
		Fields: []Field{{Key: "url", Label: "Server URL", Type: "url", Required: true, Placeholder: "https://chat.example.com", V: "isURL"},
			f("login_id", "Login ID", "text", true, "alerts-bot", ""), f("password", "Password", "password", true, "", ""),
			list("channel_ids", "Channel IDs", "", "")},
		build: func(ctx context.Context, c map[string]string, _ Event, _ *http.Client) (nlib.Notifier, error) {
			m := mattermost.New(c["url"])
			if err := m.LoginWithCredentials(ctx, c["login_id"], c["password"]); err != nil {
				return nil, err
			}
			m.AddReceivers(splitList(c["channel_ids"])...)
			return m, nil
		}})
	register(&Provider{Key: "rocketchat", Label: "Rocket.Chat", Group: "Chat",
		Fields: []Field{f("host", "Server", "text", true, "chat.example.com", "Host name and optional port, without the scheme."),
			{Key: "scheme", Label: "Scheme", Type: "select", Default: "https", Options: [][2]string{{"https", "HTTPS"}, {"http", "HTTP"}}},
			f("user_id", "User ID", "text", true, "", ""), f("token", "Access Token", "password", true, "", "A personal access token of that user."),
			list("channels", "Channels", "alerts", "")},
		build: func(_ context.Context, c map[string]string, _ Event, _ *http.Client) (nlib.Notifier, error) {
			r, err := rocketchat.New(c["host"], c["scheme"], c["user_id"], c["token"])
			if err != nil {
				return nil, err
			}
			r.AddReceivers(splitList(c["channels"])...)
			return r, nil
		}})
	register(&Provider{Key: "matrix", Label: "Matrix", Group: "Chat",
		Fields: []Field{{Key: "home_server", Label: "Homeserver URL", Type: "url", Required: true, Placeholder: "https://matrix.example.org", V: "isURL"},
			f("user_id", "User ID", "text", true, "@cmddy:example.org", ""), f("access_token", "Access Token", "password", true, "", ""),
			f("room_id", "Room ID", "text", true, "!abcdef:example.org", "")},
		build: func(_ context.Context, c map[string]string, _ Event, _ *http.Client) (nlib.Notifier, error) {
			m, err := matrix.New(id.UserID(c["user_id"]), id.RoomID(c["room_id"]), c["home_server"], c["access_token"])
			if err != nil {
				return nil, err
			}
			return m, nil
		}})
	register(&Provider{Key: "dingding", Label: "DingTalk", Group: "Chat",
		Fields: []Field{f("token", "Access Token", "password", true, "", "From the robot's webhook URL."), f("secret", "Signing Secret", "password", true, "SEC...", "")},
		build: func(_ context.Context, c map[string]string, _ Event, _ *http.Client) (nlib.Notifier, error) {
			return dingding.New(&dingding.Config{Token: c["token"], Secret: c["secret"]}), nil
		}})
	register(&Provider{Key: "lark_webhook", Label: "Lark / Feishu Webhook", Group: "Chat",
		Fields: []Field{{Key: "url", Label: "Webhook URL", Type: "url", Required: true, Placeholder: "https://open.feishu.cn/open-apis/bot/v2/hook/...", V: "isURL"}},
		build: func(_ context.Context, c map[string]string, _ Event, _ *http.Client) (nlib.Notifier, error) {
			return lark.NewWebhookService(c["url"]), nil
		}})
	register(&Provider{Key: "lark_app", Label: "Lark / Feishu App", Group: "Chat",
		Fields: []Field{f("app_id", "App ID", "text", true, "cli_...", ""), f("app_secret", "App Secret", "password", true, "", ""),
			list("receivers", "Receivers", "email:me@example.com\nchat_id:oc_...", "Each as type:id, type being email, chat_id, open_id, user_id or union_id.")},
		build: func(_ context.Context, c map[string]string, _ Event, _ *http.Client) (nlib.Notifier, error) {
			s := lark.NewCustomAppService(c["app_id"], c["app_secret"])
			for _, r := range splitList(c["receivers"]) {
				typ, v, _ := strings.Cut(r, ":")
				switch strings.TrimSpace(typ) {
				case "email":
					s.AddReceivers(lark.Email(strings.TrimSpace(v)))
				case "chat_id":
					s.AddReceivers(lark.ChatID(strings.TrimSpace(v)))
				case "open_id":
					s.AddReceivers(lark.OpenID(strings.TrimSpace(v)))
				case "user_id":
					s.AddReceivers(lark.UserID(strings.TrimSpace(v)))
				case "union_id":
					s.AddReceivers(lark.UnionID(strings.TrimSpace(v)))
				default:
					return nil, fmt.Errorf("receiver %q: use email:, chat_id:, open_id:, user_id: or union_id:", r)
				}
			}
			return s, nil
		}})
	register(&Provider{Key: "line", Label: "LINE", Group: "Chat",
		Fields: []Field{f("channel_secret", "Channel Secret", "password", true, "", ""), f("access_token", "Channel Access Token", "password", true, "", ""),
			list("receivers", "User or Group IDs", "U4af4980629...", "")},
		build: func(_ context.Context, c map[string]string, _ Event, _ *http.Client) (nlib.Notifier, error) {
			l, err := line.New(c["channel_secret"], c["access_token"])
			if err != nil {
				return nil, err
			}
			l.AddReceivers(splitList(c["receivers"])...)
			return l, nil
		}})
	register(&Provider{Key: "viber", Label: "Viber", Group: "Chat",
		Fields: []Field{f("app_key", "Bot Token", "password", true, "", ""), f("sender_name", "Sender Name", "text", true, "CMDdy", ""),
			{Key: "sender_avatar", Label: "Sender Avatar URL", Type: "url", V: "isURL"},
			list("receivers", "Subscriber IDs", "", "Users subscribed to the bot.")},
		build: func(_ context.Context, c map[string]string, _ Event, _ *http.Client) (nlib.Notifier, error) {
			v := viber.New(c["app_key"], c["sender_name"], c["sender_avatar"])
			v.AddReceivers(splitList(c["receivers"])...)
			return v, nil
		}})

	// ---------- Push ----------
	register(&Provider{Key: "pushover", Label: "Pushover", Group: "Push",
		Fields: []Field{f("app_token", "Application Token", "password", true, "", ""), list("recipients", "User or Group Keys", "", "")},
		build: func(_ context.Context, c map[string]string, _ Event, _ *http.Client) (nlib.Notifier, error) {
			p := pushover.New(c["app_token"])
			p.AddReceivers(splitList(c["recipients"])...)
			return p, nil
		}})
	register(&Provider{Key: "pushbullet", Label: "Pushbullet", Group: "Push",
		Fields: []Field{f("api_token", "Access Token", "password", true, "o.abc...", ""), list("devices", "Device Nicknames", "Phone", "")},
		build: func(_ context.Context, c map[string]string, _ Event, _ *http.Client) (nlib.Notifier, error) {
			p := pushbullet.New(c["api_token"])
			p.AddReceivers(splitList(c["devices"])...)
			return p, nil
		}})
	register(&Provider{Key: "bark", Label: "Bark", Group: "Push",
		Fields: []Field{f("device_key", "Device Key", "password", true, "", ""),
			{Key: "servers", Label: "Servers", Type: "textarea", Placeholder: "https://api.day.app", List: "lines", Info: "Optional; the public server is used when empty. " + userList}},
		build: func(_ context.Context, c map[string]string, _ Event, _ *http.Client) (nlib.Notifier, error) {
			return bark.NewWithServers(c["device_key"], splitList(c["servers"])...), nil
		}})
	register(&Provider{Key: "webpush", Label: "Web Push", Group: "Push",
		Fields: []Field{f("vapid_public", "VAPID Public Key", "text", true, "", ""), f("vapid_private", "VAPID Private Key", "password", true, "", ""),
			{Key: "subscriptions", Label: "Subscriptions", Type: "textarea", Required: true, Placeholder: `{"endpoint":"https://...","keys":{"auth":"...","p256dh":"..."}}`,
				Info: "Browser push subscriptions as JSON: one object per line, or a JSON array."}},
		build: func(_ context.Context, c map[string]string, _ Event, _ *http.Client) (nlib.Notifier, error) {
			var subs []webpush.Subscription
			raw := strings.TrimSpace(c["subscriptions"])
			if strings.HasPrefix(raw, "[") {
				if err := json.Unmarshal([]byte(raw), &subs); err != nil {
					return nil, fmt.Errorf("subscriptions: %w", err)
				}
			} else {
				for _, line := range strings.Split(raw, "\n") {
					if line = strings.TrimSpace(line); line == "" {
						continue
					}
					var s webpush.Subscription
					if err := json.Unmarshal([]byte(line), &s); err != nil {
						return nil, fmt.Errorf("subscription: %w", err)
					}
					subs = append(subs, s)
				}
			}
			w := webpush.New(c["vapid_public"], c["vapid_private"])
			w.AddReceivers(subs...)
			return w, nil
		}})

	// ---------- Email ----------
	register(&Provider{Key: "email", Label: "Email (SMTP)", Group: "Email",
		Fields: []Field{f("host", "SMTP Server", "text", true, "smtp.example.com", ""),
			{Key: "port", Label: "Port", Type: "number", Placeholder: "587", Info: "Empty: 587 for STARTTLS, 465 for TLS, 25 for none."},
			{Key: "security", Label: "Security", Type: "select", Default: "starttls", Options: [][2]string{{"starttls", "STARTTLS"}, {"tls", "TLS"}, {"none", "None (LAN Relay Only)"}}},
			f("username", "Username", "text", false, "alerts@example.com", "Optional."), f("password", "Password", "password", false, "", ""),
			f("from", "From", "text", true, "CMDdy <alerts@example.com>", ""),
			list("to", "To", "me@example.com", "")},
		build: func(ctx context.Context, c map[string]string, _ Event, _ *http.Client) (nlib.Notifier, error) {
			port := c["port"]
			if port == "" {
				port = map[string]string{"tls": "465", "none": "25"}[c["security"]]
				if port == "" {
					port = "587"
				}
			}
			if c["security"] == "tls" {
				return &smtpTLS{host: c["host"], port: port, user: c["username"], pass: c["password"], from: c["from"], to: splitList(c["to"])}, nil
			}
			m := mail.New(c["from"], c["host"]+":"+port)
			m.BodyFormat(mail.PlainText)
			if c["username"] != "" {
				m.AuthenticateSMTP("", c["username"], c["password"], c["host"])
			}
			m.AddReceivers(splitList(c["to"])...)
			return m, nil
		}})
	register(&Provider{Key: "mailgun", Label: "Mailgun", Group: "Email",
		Fields: []Field{f("domain", "Domain", "text", true, "mg.example.com", ""), f("api_key", "API Key", "password", true, "", ""),
			{Key: "region", Label: "Region", Type: "select", Default: "us", Options: [][2]string{{"us", "US"}, {"eu", "EU"}}},
			f("from", "From", "text", true, "CMDdy <alerts@mg.example.com>", ""), list("to", "To", "me@example.com", "")},
		build: func(_ context.Context, c map[string]string, _ Event, _ *http.Client) (nlib.Notifier, error) {
			var opts []mailgun.Option
			if c["region"] == "eu" {
				opts = append(opts, mailgun.WithEurope())
			}
			m := mailgun.New(c["domain"], c["api_key"], c["from"], opts...)
			m.AddReceivers(splitList(c["to"])...)
			return m, nil
		}})
	register(&Provider{Key: "mailtrap", Label: "Mailtrap", Group: "Email",
		Fields: []Field{f("api_key", "API Token", "password", true, "", ""), f("from", "From Address", "email", true, "alerts@example.com", ""),
			f("from_name", "From Name", "text", false, "CMDdy", ""), list("to", "To", "me@example.com", "")},
		build: func(_ context.Context, c map[string]string, _ Event, client *http.Client) (nlib.Notifier, error) {
			opts := []mailtrap.Option{mailtrap.WithHTTPClient(client)}
			if c["from_name"] != "" {
				opts = append(opts, mailtrap.WithSenderName(c["from_name"]))
			}
			m := mailtrap.New(c["api_key"], c["from"], opts...)
			m.BodyFormat(mailtrap.PlainText)
			m.AddReceivers(splitList(c["to"])...)
			return m, nil
		}})
	register(&Provider{Key: "sendgrid", Label: "SendGrid", Group: "Email",
		Fields: []Field{f("api_key", "API Key", "password", true, "SG....", ""), f("from", "From Address", "email", true, "alerts@example.com", ""),
			f("from_name", "From Name", "text", false, "CMDdy", ""), list("to", "To", "me@example.com", "")},
		build: func(_ context.Context, c map[string]string, _ Event, _ *http.Client) (nlib.Notifier, error) {
			s := sendgrid.New(c["api_key"], c["from"], nameOr(c["from_name"], "CMDdy"))
			s.BodyFormat(sendgrid.PlainText)
			s.AddReceivers(splitList(c["to"])...)
			return s, nil
		}})
	register(&Provider{Key: "amazon_ses", Label: "Amazon SES", Group: "Email",
		Fields: []Field{f("access_key_id", "Access Key ID", "text", true, "AKIA...", ""), f("secret_key", "Secret Access Key", "password", true, "", ""),
			f("region", "Region", "text", true, "eu-west-1", ""), f("from", "From Address", "email", true, "alerts@example.com", ""), list("to", "To", "me@example.com", "")},
		build: func(_ context.Context, c map[string]string, _ Event, _ *http.Client) (nlib.Notifier, error) {
			s, err := amazonses.New(c["access_key_id"], c["secret_key"], c["region"], c["from"])
			if err != nil {
				return nil, err
			}
			s.AddReceivers(splitList(c["to"])...)
			return s, nil
		}})

	// ---------- SMS ----------
	register(&Provider{Key: "twilio", Label: "Twilio", Group: "SMS",
		Fields: []Field{f("account_sid", "Account SID", "text", true, "AC...", ""), f("auth_token", "Auth Token", "password", true, "", ""),
			f("from", "From Number", "tel", true, "+15551234567", ""), list("to", "To Numbers", "+15557654321", "")},
		build: func(_ context.Context, c map[string]string, _ Event, _ *http.Client) (nlib.Notifier, error) {
			s, err := twilio.New(c["account_sid"], c["auth_token"], c["from"])
			if err != nil {
				return nil, err
			}
			s.AddReceivers(splitList(c["to"])...)
			return s, nil
		}})
	register(&Provider{Key: "plivo", Label: "Plivo", Group: "SMS",
		Fields: []Field{f("auth_id", "Auth ID", "text", true, "", ""), f("auth_token", "Auth Token", "password", true, "", ""),
			f("source", "Source Number", "tel", true, "+15551234567", "A Plivo number or Powerpack UUID."), list("to", "To Numbers", "+15557654321", "")},
		build: func(_ context.Context, c map[string]string, _ Event, client *http.Client) (nlib.Notifier, error) {
			s, err := plivo.New(&plivo.ClientOptions{AuthID: c["auth_id"], AuthToken: c["auth_token"], HTTPClient: client}, &plivo.MessageOptions{Source: c["source"]})
			if err != nil {
				return nil, err
			}
			s.AddReceivers(splitList(c["to"])...)
			return s, nil
		}})
	register(&Provider{Key: "textmagic", Label: "TextMagic", Group: "SMS",
		Fields: []Field{f("username", "Username", "text", true, "", ""), f("api_key", "API Key", "password", true, "", ""), list("to", "To Numbers", "+15557654321", "")},
		build: func(_ context.Context, c map[string]string, _ Event, _ *http.Client) (nlib.Notifier, error) {
			s := textmagic.New(c["username"], c["api_key"])
			s.AddReceivers(splitList(c["to"])...)
			return s, nil
		}})
	register(&Provider{Key: "pushbullet_sms", Label: "Pushbullet SMS", Group: "SMS",
		Fields: []Field{f("api_token", "Access Token", "password", true, "o.abc...", ""), f("device", "Phone Nickname", "text", true, "Phone", "The phone that sends the SMS."),
			list("to", "To Numbers", "+15557654321", "")},
		build: func(_ context.Context, c map[string]string, _ Event, _ *http.Client) (nlib.Notifier, error) {
			s, err := pushbullet.NewSMS(c["api_token"], c["device"])
			if err != nil {
				return nil, err
			}
			s.AddReceivers(splitList(c["to"])...)
			return s, nil
		}})
	register(&Provider{Key: "amazon_sns", Label: "Amazon SNS", Group: "SMS",
		Fields: []Field{f("access_key_id", "Access Key ID", "text", true, "AKIA...", ""), f("secret_key", "Secret Access Key", "password", true, "", ""),
			f("region", "Region", "text", true, "eu-west-1", ""), list("topics", "Topic ARNs", "arn:aws:sns:eu-west-1:123456789012:alerts", "")},
		build: func(_ context.Context, c map[string]string, _ Event, _ *http.Client) (nlib.Notifier, error) {
			s, err := amazonsns.New(c["access_key_id"], c["secret_key"], c["region"])
			if err != nil {
				return nil, err
			}
			s.AddReceivers(splitList(c["topics"])...)
			return s, nil
		}})

	// ---------- Incidents ----------
	register(&Provider{Key: "pagerduty", Label: "PagerDuty", Group: "Incidents",
		Fields: []Field{f("token", "API Token", "password", true, "", "A REST API key."), f("from", "From Email", "email", true, "oncall@example.com", "A PagerDuty user's email."),
			list("services", "Service IDs", "PABC123", "An incident is opened on each."),
			{Key: "urgency", Label: "Urgency", Type: "select", Options: [][2]string{{"", "Service Default"}, {"high", "High"}, {"low", "Low"}}},
			f("priority_id", "Priority ID", "text", false, "", "Optional.")},
		build: func(_ context.Context, c map[string]string, _ Event, _ *http.Client) (nlib.Notifier, error) {
			p, err := pagerduty.New(c["token"])
			if err != nil {
				return nil, err
			}
			p.SetFromAddress(c["from"])
			p.AddReceivers(splitList(c["services"])...)
			if c["urgency"] != "" {
				p.SetUrgency(c["urgency"])
			}
			if c["priority_id"] != "" {
				p.SetPriorityID(c["priority_id"])
			}
			return p, nil
		}})

	// ---------- Social ----------
	register(&Provider{Key: "reddit", Label: "Reddit", Group: "Social", Info: "Sends a private message from a Reddit script app's account.",
		Fields: []Field{f("client_id", "Client ID", "text", true, "", ""), f("client_secret", "Client Secret", "password", true, "", ""),
			f("username", "Username", "text", true, "", ""), f("password", "Password", "password", true, "", ""), list("recipients", "Recipients", "username", "")},
		build: func(_ context.Context, c map[string]string, _ Event, _ *http.Client) (nlib.Notifier, error) {
			r, err := reddit.New(c["client_id"], c["client_secret"], c["username"], c["password"])
			if err != nil {
				return nil, err
			}
			r.AddReceivers(splitList(c["recipients"])...)
			return r, nil
		}})
	register(&Provider{Key: "twitter", Label: "X (Twitter)", Group: "Social", Info: "Sends direct messages to the user IDs listed.",
		Fields: []Field{f("consumer_key", "API Key", "text", true, "", ""), f("consumer_secret", "API Secret", "password", true, "", ""),
			f("access_token", "Access Token", "text", true, "", ""), f("access_token_secret", "Access Token Secret", "password", true, "", ""),
			list("recipients", "User IDs", "1234567890", "")},
		build: func(_ context.Context, c map[string]string, _ Event, _ *http.Client) (nlib.Notifier, error) {
			t, err := twitter.New(twitter.Credentials{ConsumerKey: c["consumer_key"], ConsumerSecret: c["consumer_secret"],
				AccessToken: c["access_token"], AccessTokenSecret: c["access_token_secret"]})
			if err != nil {
				return nil, err
			}
			t.AddReceivers(splitList(c["recipients"])...)
			return t, nil
		}})
}

// htmlEscaped escapes the message for services that parse HTML (Telegram).
type htmlEscaped struct{ nlib.Notifier }

func (h htmlEscaped) Send(ctx context.Context, subject, message string) error {
	return h.Notifier.Send(ctx, "<b>"+html.EscapeString(subject)+"</b>", html.EscapeString(message))
}
