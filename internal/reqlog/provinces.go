package reqlog

import (
	"errors"
	"fmt"
	"time"
)

// ProvinceCount is one province's requests, and how many of them were blocked.
type ProvinceCount struct {
	Key     string `json:"key"`
	Count   int64  `json:"count"`
	Blocked int64  `json:"blocked"`
}

// UnknownProvince in a country filter ("CA-UNK") matches the rows without a province.
const UnknownProvince = "UNK"

// Networks a filter can be narrowed to.
const (
	NetPublic = "public"
	NetLAN    = "lan"
)

// lanCond matches the addresses of Caddy's private_ranges (what LAN-only rules let in).
const lanCond = `(ip GLOB '10.*' OR ip GLOB '192.168.*' OR ip GLOB '127.*' OR ip GLOB '172.1[6-9].*' OR ip GLOB '172.2[0-9].*'
	OR ip GLOB '172.3[01].*' OR ip = '::1' OR ip GLOB 'fd[0-9a-f][0-9a-f]:*')`

// migrations change the tables of an existing database, in order; PRAGMA user_version is
// how many were applied. Adding a column doesn't rewrite the rows, however many there are.
var migrations = []string{
	`ALTER TABLE requests ADD COLUMN province TEXT NOT NULL DEFAULT ''`,
}

func (s *Store) migrate() error {
	var v int
	if err := s.db.QueryRow(`PRAGMA user_version`).Scan(&v); err != nil {
		return err
	}
	for ; v < len(migrations); v++ {
		tx, err := s.db.Begin()
		if err != nil {
			return err
		}
		if _, err = tx.Exec(migrations[v]); err == nil {
			_, err = tx.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, v+1))
		}
		if err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("upgrade request history to v%d: %w", v+1, err)
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

// BackfillStatus is the progress of filling in provinces, by unique IP address.
type BackfillStatus struct {
	Running   bool   `json:"running"`
	Total     int64  `json:"total"`
	Done      int64  `json:"done"`
	Filled    int64  `json:"filled"` // requests that got a province
	Cancelled bool   `json:"cancelled"`
	Error     string `json:"error,omitempty"`
}

// ErrBackfillRunning is returned when provinces are already being filled in.
var ErrBackfillRunning = errors.New("past requests are already being filled in")

const (
	backfillBatch = 200
	backfillPause = 50 * time.Millisecond // lets request logging use the one connection
	backfillWhere = ` FROM requests WHERE province = '' AND ip <> '' AND NOT ` + lanCond
)

// Backfill returns the progress of the current or last run.
func (s *Store) Backfill() BackfillStatus {
	s.fillMu.Lock()
	defer s.fillMu.Unlock()
	return s.fill
}

// StartBackfill looks up the province of every recorded public IP that has none, in the
// background. Rows that already have a province are left alone.
func (s *Store) StartBackfill() error {
	s.fillMu.Lock()
	defer s.fillMu.Unlock()
	if s.fill.Running {
		return ErrBackfillRunning
	}
	s.fill = BackfillStatus{Running: true}
	s.fillStop, s.fillDone = make(chan struct{}), make(chan struct{})
	go s.backfill(s.fillStop, s.fillDone)
	return nil
}

// CancelBackfill stops a run and waits for it to end. What it filled in stays.
func (s *Store) CancelBackfill() {
	s.fillMu.Lock()
	stop, done := s.fillStop, s.fillDone
	s.fillStop = nil
	s.fillMu.Unlock()
	if stop != nil {
		close(stop)
	}
	if done != nil {
		<-done
	}
}

func (s *Store) backfill(stop <-chan struct{}, done chan<- struct{}) {
	defer close(done)
	cancelled, err := s.fillProvinces(stop)
	s.fillMu.Lock()
	defer s.fillMu.Unlock()
	s.fill.Running, s.fill.Cancelled = false, cancelled
	if err != nil {
		s.fill.Error = err.Error()
	}
}

func (s *Store) fillProvinces(stop <-chan struct{}) (cancelled bool, err error) {
	if err := s.Flush(); err != nil {
		return false, err
	}
	var total int64
	if err := s.db.QueryRow(`SELECT COUNT(DISTINCT ip)` + backfillWhere).Scan(&total); err != nil {
		return false, err
	}
	s.fillMu.Lock()
	s.fill.Total = total
	s.fillMu.Unlock()
	last := ""
	for {
		select {
		case <-stop:
			return true, nil
		case <-time.After(backfillPause):
		}
		ips, err := s.blankIPs(last)
		if err != nil || len(ips) == 0 {
			return false, err
		}
		filled, err := s.fillBatch(ips)
		if err != nil {
			return false, err
		}
		last = ips[len(ips)-1]
		s.fillMu.Lock()
		s.fill.Done += int64(len(ips))
		s.fill.Total = max(s.fill.Total, s.fill.Done) // new addresses arrive meanwhile
		s.fill.Filled += filled
		s.fillMu.Unlock()
	}
}

// blankIPs returns the next public addresses after last that have rows without a province.
func (s *Store) blankIPs(last string) ([]string, error) {
	rows, err := s.db.Query(`SELECT DISTINCT ip`+backfillWhere+` AND ip > ? ORDER BY ip LIMIT ?`, last, backfillBatch)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ips []string
	for rows.Next() {
		var ip string
		if err := rows.Scan(&ip); err != nil {
			return nil, err
		}
		ips = append(ips, ip)
	}
	return ips, rows.Err()
}

func (s *Store) fillBatch(ips []string) (int64, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	var filled int64
	for _, ip := range ips {
		country, province := s.Locate(ip)
		if country == "" || province == "" {
			continue
		}
		// An address that moved to another country since keeps its recorded country, without
		// a province of the new one.
		res, err := tx.Exec(`UPDATE requests SET country = ?, province = ? WHERE ip = ? AND province = '' AND country IN ('', ?)`,
			country, province, ip, country)
		if err != nil {
			_ = tx.Rollback()
			return 0, err
		}
		n, _ := res.RowsAffected()
		filled += n
	}
	return filled, tx.Commit()
}
