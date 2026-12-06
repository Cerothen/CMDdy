package database

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/Cerothen/CMDdy/internal/models"
)

// StatRow is one bucket of a host's traffic and health history.
type StatRow struct {
	HostID   int64
	Res      string // m, h, d, w
	TS       int64  // bucket start, unix seconds
	Requests int64
	S2xx     int64
	S3xx     int64
	S4xx     int64
	S5xx     int64
	Dropped  int64
	BytesOut int64
	BytesIn  int64
	DurSumMs float64
	DurMaxMs float64
	HcOK     int64
	HcFail   int64
	HcMsSum  float64
	DownReqs int64 // requests answered while the backend was down (not counted as errors)
	// WSReqs are WebSocket (upgraded) connections. Their duration is the connection's
	// lifetime, so they are left out of DurSumMs and DurMaxMs.
	WSReqs int64
}

const statUpsert = `INSERT INTO host_stats (host_id, res, ts, requests, s2xx, s3xx, s4xx, s5xx, dropped, bytes_out, bytes_in, dur_sum_ms, dur_max_ms, hc_ok, hc_fail, hc_ms_sum, down_reqs, ws_reqs)
	VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	ON CONFLICT(host_id, res, ts) DO UPDATE SET
		requests = requests + excluded.requests, s2xx = s2xx + excluded.s2xx, s3xx = s3xx + excluded.s3xx,
		s4xx = s4xx + excluded.s4xx, s5xx = s5xx + excluded.s5xx, dropped = dropped + excluded.dropped,
		bytes_out = bytes_out + excluded.bytes_out, bytes_in = bytes_in + excluded.bytes_in,
		dur_sum_ms = dur_sum_ms + excluded.dur_sum_ms, dur_max_ms = MAX(dur_max_ms, excluded.dur_max_ms),
		hc_ok = hc_ok + excluded.hc_ok, hc_fail = hc_fail + excluded.hc_fail, hc_ms_sum = hc_ms_sum + excluded.hc_ms_sum,
		down_reqs = down_reqs + excluded.down_reqs, ws_reqs = ws_reqs + excluded.ws_reqs`

func statArgs(r StatRow) []interface{} {
	return []interface{}{r.HostID, r.Res, r.TS, r.Requests, r.S2xx, r.S3xx, r.S4xx, r.S5xx, r.Dropped,
		r.BytesOut, r.BytesIn, r.DurSumMs, r.DurMaxMs, r.HcOK, r.HcFail, r.HcMsSum, r.DownReqs, r.WSReqs}
}

// AddStats adds the rows' counts to the stored buckets.
func (db *DB) AddStats(rows []StatRow) error {
	if len(rows) == 0 {
		return nil
	}
	tx, err := db.conn.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, r := range rows {
		if _, err := tx.Exec(statUpsert, statArgs(r)...); err != nil {
			return err
		}
	}
	return tx.Commit()
}

const statCols = `host_id, res, ts, requests, s2xx, s3xx, s4xx, s5xx, dropped, bytes_out, bytes_in, dur_sum_ms, dur_max_ms, hc_ok, hc_fail, hc_ms_sum, down_reqs, ws_reqs`

func scanStats(rows interface {
	Next() bool
	Scan(...interface{}) error
}) ([]StatRow, error) {
	var out []StatRow
	for rows.Next() {
		var r StatRow
		if err := rows.Scan(&r.HostID, &r.Res, &r.TS, &r.Requests, &r.S2xx, &r.S3xx, &r.S4xx, &r.S5xx, &r.Dropped,
			&r.BytesOut, &r.BytesIn, &r.DurSumMs, &r.DurMaxMs, &r.HcOK, &r.HcFail, &r.HcMsSum, &r.DownReqs, &r.WSReqs); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

// StatsSince returns every row (any resolution) at or after since; hostID 0 = all hosts.
// Negative ids hold the SSH tunnel's history (see hoststats) and are only returned when
// asked for by id.
func (db *DB) StatsSince(hostID int64, since int64) ([]StatRow, error) {
	q := `SELECT ` + statCols + ` FROM host_stats WHERE ts >= ?`
	args := []interface{}{since}
	if hostID != 0 {
		q += ` AND host_id = ?`
		args = append(args, hostID)
	} else {
		q += ` AND host_id > 0`
	}
	rows, err := db.conn.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanStats(rows)
}

// CondenseStats moves rows of resolution from older than before into resolution to,
// merging them into the bucket align(ts). Returns the number of rows condensed.
func (db *DB) CondenseStats(from, to string, before int64, align func(int64) int64) (int, error) {
	tx, err := db.conn.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	rows, err := tx.Query(`SELECT `+statCols+` FROM host_stats WHERE res = ? AND ts < ?`, from, before)
	if err != nil {
		return 0, err
	}
	list, err := scanStats(rows)
	rows.Close()
	if err != nil {
		return 0, err
	}
	if len(list) == 0 {
		return 0, nil
	}
	merged := map[[2]int64]*StatRow{}
	var order [][2]int64
	for _, r := range list {
		k := [2]int64{r.HostID, align(r.TS)}
		m := merged[k]
		if m == nil {
			m = &StatRow{HostID: r.HostID, Res: to, TS: k[1]}
			merged[k] = m
			order = append(order, k)
		}
		m.Requests += r.Requests
		m.S2xx += r.S2xx
		m.S3xx += r.S3xx
		m.S4xx += r.S4xx
		m.S5xx += r.S5xx
		m.Dropped += r.Dropped
		m.BytesOut += r.BytesOut
		m.BytesIn += r.BytesIn
		m.DurSumMs += r.DurSumMs
		if r.DurMaxMs > m.DurMaxMs {
			m.DurMaxMs = r.DurMaxMs
		}
		m.HcOK += r.HcOK
		m.HcFail += r.HcFail
		m.HcMsSum += r.HcMsSum
		m.DownReqs += r.DownReqs
		m.WSReqs += r.WSReqs
	}
	for _, k := range order {
		if _, err := tx.Exec(statUpsert, statArgs(*merged[k])...); err != nil {
			return 0, err
		}
	}
	if _, err := tx.Exec(`DELETE FROM host_stats WHERE res = ? AND ts < ?`, from, before); err != nil {
		return 0, err
	}
	return len(list), tx.Commit()
}

// DeleteStatsBefore removes all history older than before. Returns rows deleted.
func (db *DB) DeleteStatsBefore(before int64) (int, error) {
	res, err := db.conn.Exec(`DELETE FROM host_stats WHERE ts < ?`, before)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	_, _ = db.conn.Exec(`DELETE FROM health_events WHERE ts < ?`, before)
	return int(n), nil
}

// DeleteHostStats removes a host's history.
func (db *DB) DeleteHostStats(hostID int64) error {
	if _, err := db.conn.Exec(`DELETE FROM host_stats WHERE host_id = ?`, hostID); err != nil {
		return err
	}
	_, err := db.conn.Exec(`DELETE FROM health_events WHERE host_id = ?`, hostID)
	return err
}

// StatsInfo summarizes the stored history.
type StatsInfo struct {
	Rows    map[string]int64 `json:"rows"`
	Oldest  *time.Time       `json:"oldest,omitempty"`
	DBBytes int64            `json:"db_bytes"`
}

// GetStatsInfo counts history rows per resolution.
func (db *DB) GetStatsInfo() StatsInfo {
	info := StatsInfo{Rows: map[string]int64{"m": 0, "h": 0, "d": 0, "w": 0}}
	if rows, err := db.conn.Query(`SELECT res, COUNT(*) FROM host_stats GROUP BY res`); err == nil {
		for rows.Next() {
			var r string
			var n int64
			if rows.Scan(&r, &n) == nil {
				info.Rows[r] = n
			}
		}
		rows.Close()
	}
	var oldest *int64
	if db.conn.QueryRow(`SELECT MIN(ts) FROM host_stats`).Scan(&oldest) == nil && oldest != nil {
		t := time.Unix(*oldest, 0)
		info.Oldest = &t
	}
	var pages, size int64
	_ = db.conn.QueryRow(`PRAGMA page_count`).Scan(&pages)
	_ = db.conn.QueryRow(`PRAGMA page_size`).Scan(&size)
	info.DBBytes = pages * size
	return info
}

// Vacuum compacts the database file.
func (db *DB) Vacuum() error {
	_, err := db.conn.Exec(`VACUUM`)
	return err
}

// ---------- settings ----------

func (db *DB) getJSONSetting(col string, v interface{}) bool {
	var raw string
	if err := db.conn.QueryRow(`SELECT ` + col + ` FROM global_settings WHERE id = 1`).Scan(&raw); err != nil || strings.TrimSpace(raw) == "" {
		return false
	}
	raw, err := db.open(raw)
	if err != nil {
		return false
	}
	return json.Unmarshal([]byte(raw), v) == nil
}

// GetStatsSettings returns the history retention settings.
func (db *DB) GetStatsSettings() models.StatsSettings {
	s := models.DefaultStatsSettings()
	db.getJSONSetting("stats_settings", &s)
	return s.Normalized()
}

// SaveStatsSettings stores the history retention settings.
func (db *DB) SaveStatsSettings(s models.StatsSettings) error {
	_, err := db.conn.Exec(`UPDATE global_settings SET stats_settings = ? WHERE id = 1`, marshalJSON(s.Normalized()))
	return err
}

// GetHealthSettings returns the global health check defaults.
func (db *DB) GetHealthSettings() models.HealthSettings {
	s := models.DefaultHealthSettings()
	// Left empty so settings saved before the per-type defaults seed them (Normalized).
	s.HTTPActive, s.HTTPPassive, s.TCP, s.Ping = models.HealthHTTPActive{}, models.HealthPassive{}, models.HealthProbe{}, models.HealthProbe{}
	db.getJSONSetting("health_settings", &s)
	return s.Normalized()
}

// SaveHealthSettings stores the global health check defaults.
func (db *DB) SaveHealthSettings(s models.HealthSettings) error {
	_, err := db.conn.Exec(`UPDATE global_settings SET health_settings = ? WHERE id = 1`, marshalJSON(s))
	return err
}

// GetNotifySettings returns the notification settings.
func (db *DB) GetNotifySettings() models.NotifySettings {
	s := models.DefaultNotifySettings()
	db.getJSONSetting("notify_settings", &s)
	return s.Normalized()
}

// SaveNotifySettings stores the notification settings.
func (db *DB) SaveNotifySettings(s models.NotifySettings) error {
	sealed, err := db.sealJSON(s.Normalized())
	if err != nil {
		return err
	}
	_, err = db.conn.Exec(`UPDATE global_settings SET notify_settings = ? WHERE id = 1`, sealed)
	return err
}

// ---------- health events ----------

// AddHealthEvent records an up/down transition.
func (db *DB) AddHealthEvent(hostID int64, t time.Time, state, detail string) error {
	_, err := db.conn.Exec(`INSERT INTO health_events (host_id, ts, state, detail) VALUES (?, ?, ?, ?)`, hostID, t.Unix(), state, detail)
	return err
}

// HealthEvents returns a host's transitions since a time, newest first.
func (db *DB) HealthEvents(hostID int64, since time.Time, limit int) ([]models.HealthEvent, error) {
	rows, err := db.conn.Query(`SELECT id, host_id, ts, state, detail FROM health_events WHERE host_id = ? AND ts >= ? ORDER BY ts DESC, id DESC LIMIT ?`,
		hostID, since.Unix(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []models.HealthEvent{}
	for rows.Next() {
		var e models.HealthEvent
		var ts int64
		if err := rows.Scan(&e.ID, &e.HostID, &ts, &e.State, &e.Detail); err != nil {
			return nil, err
		}
		e.Time = time.Unix(ts, 0)
		out = append(out, e)
	}
	return out, nil
}

// LastHealthEvent returns a host's latest transition, if any.
func (db *DB) LastHealthEvent(hostID int64) *models.HealthEvent {
	list, err := db.HealthEvents(hostID, time.Unix(0, 0), 1)
	if err != nil || len(list) == 0 {
		return nil
	}
	return &list[0]
}

// HealthEventsBefore returns a host's last transition before t.
func (db *DB) HealthEventsBefore(hostID int64, t time.Time) (*models.HealthEvent, error) {
	var e models.HealthEvent
	var ts int64
	err := db.conn.QueryRow(`SELECT id, host_id, ts, state, detail FROM health_events WHERE host_id = ? AND ts < ? ORDER BY ts DESC, id DESC LIMIT 1`,
		hostID, t.Unix()).Scan(&e.ID, &e.HostID, &ts, &e.State, &e.Detail)
	if err != nil {
		return nil, err
	}
	e.Time = time.Unix(ts, 0)
	return &e, nil
}
