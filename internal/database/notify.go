package database

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"github.com/Cerothen/CMDdy/internal/models"
)

// StateNotifyHistoryDays is the app_state key for how many days of sent notifications are kept.
const StateNotifyHistoryDays = "notify_history_days"

var errNotifyChannelNotFound = errors.New("notification channel not found")

// IsNotifyChannelNotFound reports whether err means the channel does not exist.
func IsNotifyChannelNotFound(err error) bool { return errors.Is(err, errNotifyChannelNotFound) }

// NewNotifyChannelID returns a new random channel ID.
func NewNotifyChannelID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return "ch" + hex.EncodeToString(b)
}

const notifyChannelCols = `c.id, c.name, c.provider, c.enabled, c.config, c.notes, c.colour, c.cert_days, c.repeat_seconds,
	c.ban_digest_seconds, c.spike_errors, c.spike_percent, c.cpu_percent, c.mem_percent, c.disk_percent, c.sustain_seconds,
	(SELECT GROUP_CONCAT(e.kind) FROM notify_channel_events e WHERE e.channel_id = c.id),
	(SELECT h.ts FROM notify_history h WHERE h.channel_id = c.id ORDER BY h.ts DESC, h.id DESC LIMIT 1),
	(SELECT h.error FROM notify_history h WHERE h.channel_id = c.id ORDER BY h.ts DESC, h.id DESC LIMIT 1)`

func (db *DB) scanNotifyChannel(sc interface{ Scan(...any) error }) (models.NotifyChannel, error) {
	var c models.NotifyChannel
	var cfg string
	var events, lastErr sql.NullString
	var last sql.NullInt64
	if err := sc.Scan(&c.ID, &c.Name, &c.Provider, &c.Enabled, &cfg, &c.Notes, &c.Colour, &c.When.CertDays, &c.When.RepeatSeconds,
		&c.When.BanDigestSeconds, &c.When.SpikeErrors, &c.When.SpikePercent,
		&c.When.CPUPercent, &c.When.MemPercent, &c.When.DiskPercent, &c.When.SustainSeconds, &events, &last, &lastErr); err != nil {
		return c, err
	}
	c.Config = map[string]string{}
	if raw, err := db.open(cfg); err == nil && strings.TrimSpace(raw) != "" {
		_ = json.Unmarshal([]byte(raw), &c.Config)
	}
	// Event order follows NotifyEventKinds, not storage order.
	have := map[string]bool{}
	for _, k := range strings.Split(events.String, ",") {
		have[k] = true
	}
	c.When.Events = []string{}
	for _, k := range models.NotifyEventKinds {
		if have[k] {
			c.When.Events = append(c.When.Events, k)
		}
	}
	if last.Valid {
		t := time.Unix(last.Int64, 0)
		c.LastSent = &t
		c.LastError = lastErr.String
	}
	return c, nil
}

// ListNotifyChannels returns every notification channel, secrets included, in display order.
func (db *DB) ListNotifyChannels() ([]models.NotifyChannel, error) {
	rows, err := db.conn.Query(`SELECT ` + notifyChannelCols + ` FROM notify_channels c ORDER BY c.sort, c.created_at, c.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.NotifyChannel{}
	for rows.Next() {
		c, err := db.scanNotifyChannel(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// NotifyChannels returns the channels, or none when they can't be read.
func (db *DB) NotifyChannels() []models.NotifyChannel {
	list, _ := db.ListNotifyChannels()
	return list
}

// GetNotifyChannel returns one channel, secrets included.
func (db *DB) GetNotifyChannel(id string) (models.NotifyChannel, error) {
	c, err := db.scanNotifyChannel(db.conn.QueryRow(`SELECT `+notifyChannelCols+` FROM notify_channels c WHERE c.id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return c, errNotifyChannelNotFound
	}
	return c, err
}

// SaveNotifyChannel creates or updates a channel and its events.
func (db *DB) SaveNotifyChannel(c models.NotifyChannel) (models.NotifyChannel, error) {
	c = c.Normalized()
	if c.ID == "" {
		c.ID = NewNotifyChannelID()
	}
	tx, err := db.conn.Begin()
	if err != nil {
		return c, err
	}
	defer tx.Rollback()
	if err := db.saveNotifyChannelTx(context.Background(), tx, c); err != nil {
		return c, err
	}
	if err := tx.Commit(); err != nil {
		return c, err
	}
	return db.GetNotifyChannel(c.ID)
}

func (db *DB) saveNotifyChannelTx(ctx context.Context, tx *sql.Tx, c models.NotifyChannel) error {
	cfg, err := db.sealJSON(c.Config)
	if err != nil {
		return err
	}
	w := c.When
	if _, err := tx.ExecContext(ctx, `INSERT INTO notify_channels (id, name, provider, enabled, config, notes, colour, cert_days,
			repeat_seconds, ban_digest_seconds, spike_errors, spike_percent, cpu_percent, mem_percent, disk_percent, sustain_seconds, sort, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, (SELECT COALESCE(MAX(sort), 0) + 1 FROM notify_channels), ?)
		ON CONFLICT(id) DO UPDATE SET name = excluded.name, provider = excluded.provider, enabled = excluded.enabled,
			config = excluded.config, notes = excluded.notes, colour = excluded.colour, cert_days = excluded.cert_days,
			repeat_seconds = excluded.repeat_seconds, ban_digest_seconds = excluded.ban_digest_seconds,
			spike_errors = excluded.spike_errors, spike_percent = excluded.spike_percent, cpu_percent = excluded.cpu_percent,
			mem_percent = excluded.mem_percent, disk_percent = excluded.disk_percent, sustain_seconds = excluded.sustain_seconds`,
		c.ID, c.Name, c.Provider, c.Enabled, cfg, c.Notes, c.Colour, w.CertDays, w.RepeatSeconds, w.BanDigestSeconds,
		w.SpikeErrors, w.SpikePercent, w.CPUPercent, w.MemPercent, w.DiskPercent, w.SustainSeconds, time.Now().Unix()); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM notify_channel_events WHERE channel_id = ?`, c.ID); err != nil {
		return err
	}
	for _, k := range w.Events {
		if _, err := tx.ExecContext(ctx, `INSERT INTO notify_channel_events (channel_id, kind) VALUES (?, ?)`, c.ID, k); err != nil {
			return err
		}
	}
	return nil
}

// DeleteNotifyChannel removes a channel; its events and history go with it.
func (db *DB) DeleteNotifyChannel(id string) error {
	res, err := db.conn.Exec(`DELETE FROM notify_channels WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errNotifyChannelNotFound
	}
	return nil
}

// AddNotifyHistory records a delivered or failed notification. Entries for a channel
// that no longer exists (or a test of an unsaved one) are skipped.
func (db *DB) AddNotifyHistory(h models.NotifyHistory) error {
	if h.Time.IsZero() {
		h.Time = time.Now()
	}
	_, err := db.conn.Exec(`INSERT INTO notify_history (channel_id, ts, kind, title, message, error)
		SELECT ?, ?, ?, ?, ?, ? WHERE EXISTS (SELECT 1 FROM notify_channels WHERE id = ?)`,
		h.ChannelID, h.Time.Unix(), h.Kind, h.Title, h.Message, h.Error, h.ChannelID)
	return err
}

// NotifyHistory returns sent notifications, newest first; channelID "" means all channels.
func (db *DB) NotifyHistory(channelID string, limit, offset int) ([]models.NotifyHistory, int, error) {
	where, args := "", []any{}
	if channelID != "" {
		where, args = ` WHERE h.channel_id = ?`, append(args, channelID)
	}
	var total int
	if err := db.conn.QueryRow(`SELECT COUNT(*) FROM notify_history h`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := db.conn.Query(`SELECT h.id, h.channel_id, c.name, h.ts, h.kind, h.title, h.message, h.error
		FROM notify_history h JOIN notify_channels c ON c.id = h.channel_id`+where+`
		ORDER BY h.ts DESC, h.id DESC LIMIT ? OFFSET ?`, append(args, limit, offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []models.NotifyHistory{}
	for rows.Next() {
		var h models.NotifyHistory
		var ts int64
		if err := rows.Scan(&h.ID, &h.ChannelID, &h.Channel, &ts, &h.Kind, &h.Title, &h.Message, &h.Error); err != nil {
			return nil, 0, err
		}
		h.Time = time.Unix(ts, 0)
		out = append(out, h)
	}
	return out, total, rows.Err()
}

// NotifyHistoryCounts returns how many notifications were sent and how many failed since t.
func (db *DB) NotifyHistoryCounts(since time.Time) (sent, failed int, err error) {
	err = db.conn.QueryRow(`SELECT COUNT(*), COALESCE(SUM(error <> ''), 0) FROM notify_history WHERE ts >= ?`, since.Unix()).Scan(&sent, &failed)
	return sent - failed, failed, err
}

// PruneNotifyHistory deletes notifications sent before t.
func (db *DB) PruneNotifyHistory(before time.Time) (int64, error) {
	res, err := db.conn.Exec(`DELETE FROM notify_history WHERE ts < ?`, before.Unix())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// NotifyHistoryDays returns how many days of sent notifications are kept.
func (db *DB) NotifyHistoryDays() int {
	v, ok, err := db.GetState(StateNotifyHistoryDays)
	if err != nil || !ok {
		return models.DefaultNotifyHistoryDays
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 {
		return models.DefaultNotifyHistoryDays
	}
	return n
}

// SetNotifyHistoryDays sets how many days of sent notifications are kept (1-3650).
func (db *DB) SetNotifyHistoryDays(n int) error {
	if n < 1 || n > 3650 {
		return fmt.Errorf("history retention must be 1 to 3650 days")
	}
	return db.SetState(StateNotifyHistoryDays, strconv.Itoa(n))
}

// migrateNotifyChannels (schema v8) moves notification channels out of the
// global_settings blob into their own tables, with per-channel "when to notify"
// settings taken from the old global ones, and adds the notification history.
func migrateNotifyChannels(ctx context.Context, tx *sql.Tx) error {
	for _, q := range []string{
		`CREATE TABLE IF NOT EXISTS notify_channels (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL,
			provider TEXT NOT NULL,
			enabled INTEGER NOT NULL DEFAULT 1,
			config TEXT NOT NULL DEFAULT '',
			notes TEXT NOT NULL DEFAULT '',
			colour TEXT NOT NULL DEFAULT '',
			cert_days INTEGER NOT NULL DEFAULT 14,
			repeat_seconds INTEGER NOT NULL DEFAULT 900,
			ban_digest_seconds INTEGER NOT NULL DEFAULT 300,
			spike_errors INTEGER NOT NULL DEFAULT 20,
			spike_percent INTEGER NOT NULL DEFAULT 10,
			sort INTEGER NOT NULL DEFAULT 0,
			created_at INTEGER NOT NULL DEFAULT 0
		)`,
		`CREATE TABLE IF NOT EXISTS notify_channel_events (
			channel_id TEXT NOT NULL REFERENCES notify_channels(id) ON DELETE CASCADE,
			kind TEXT NOT NULL,
			PRIMARY KEY (channel_id, kind)
		)`,
		`CREATE TABLE IF NOT EXISTS notify_history (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			channel_id TEXT NOT NULL REFERENCES notify_channels(id) ON DELETE CASCADE,
			ts INTEGER NOT NULL,
			kind TEXT NOT NULL,
			title TEXT NOT NULL DEFAULT '',
			message TEXT NOT NULL DEFAULT '',
			error TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE INDEX IF NOT EXISTS idx_notify_history_channel ON notify_history(channel_id, ts)`,
		`CREATE INDEX IF NOT EXISTS idx_notify_history_ts ON notify_history(ts)`,
	} {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			return err
		}
	}
	// Moved channels are saved with today's columns (added again by schema v18).
	if err := addSystemAlertColumns(tx); err != nil {
		return err
	}
	var raw sql.NullString
	if err := tx.QueryRowContext(ctx, `SELECT notify_settings FROM global_settings WHERE id = 1`).Scan(&raw); err != nil || strings.TrimSpace(raw.String) == "" {
		return nil //nolint:nilerr // no settings row or nothing saved: nothing to move
	}
	db := dbFromContext(ctx)
	if db == nil {
		return fmt.Errorf("notification settings: database not in context")
	}
	plain, err := db.open(raw.String)
	if err != nil {
		// Without the key the channels can't be read; start without them rather than
		// refuse to start. The old settings stay in global_settings.notify_settings.
		log.Printf("notification channels not moved to schema v8: %v", err)
		return nil
	}
	var legacy models.LegacyNotifySettings
	if err := json.Unmarshal([]byte(plain), &legacy); err != nil {
		return nil //nolint:nilerr // unreadable legacy blob: start without channels
	}
	for i, lc := range legacy.Channels {
		c := legacy.Channel(lc)
		if c.ID == "" {
			c.ID = NewNotifyChannelID()
		}
		if err := db.saveNotifyChannelTx(ctx, tx, c); err != nil {
			return fmt.Errorf("channel %d: %w", i+1, err)
		}
	}
	_, err = tx.ExecContext(ctx, `UPDATE global_settings SET notify_settings = '' WHERE id = 1`)
	return err
}

// migrateSystemAlerts adds each channel's thresholds for system condition alerts (high
// CPU, memory and storage use).
func migrateSystemAlerts(_ context.Context, tx *sql.Tx) error { return addSystemAlertColumns(tx) }

func addSystemAlertColumns(tx *sql.Tx) error {
	for _, c := range [][2]string{
		{"cpu_percent", "INTEGER NOT NULL DEFAULT 90"},
		{"mem_percent", "INTEGER NOT NULL DEFAULT 90"},
		{"disk_percent", "INTEGER NOT NULL DEFAULT 90"},
		{"sustain_seconds", "INTEGER NOT NULL DEFAULT 300"},
	} {
		if err := addColumnIfMissing(tx, "notify_channels", c[0], c[1]); err != nil {
			return err
		}
	}
	return nil
}

type dbCtxKey struct{}

func dbFromContext(ctx context.Context) *DB {
	db, _ := ctx.Value(dbCtxKey{}).(*DB)
	return db
}
