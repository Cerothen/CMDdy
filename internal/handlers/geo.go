package handlers

import (
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/oschwald/maxminddb-golang"

	"github.com/Cerothen/CMDdy/internal/geoip"
	"github.com/Cerothen/CMDdy/internal/middleware"
	"github.com/Cerothen/CMDdy/internal/reqlog"
)

// geoDB reads the GeoIP database in use, and follows it when the file or the path changes.
type geoDB struct {
	path func() string

	mu   sync.Mutex
	r    *maxminddb.Reader
	at   time.Time // last look at the file
	file geoFile

	// The provinces of listFile, read in the background when first asked for.
	list     map[string][]geoip.Province
	listFile geoFile
	reading  bool
}

// geoFile identifies one version of a database file.
type geoFile struct {
	path string
	mod  int64
	size int64
}

func statGeo(path string) (geoFile, bool) {
	fi, err := os.Stat(path)
	if err != nil || fi.IsDir() {
		return geoFile{}, false
	}
	return geoFile{path, fi.ModTime().UnixNano(), fi.Size()}, true
}

// open returns the current reader (nil without a database). Hold mu.
func (g *geoDB) open(maxAge time.Duration) *maxminddb.Reader {
	if time.Since(g.at) <= maxAge {
		return g.r
	}
	g.at = time.Now()
	f, ok := statGeo(g.path())
	if !ok || f == g.file {
		return g.r
	}
	if r, err := maxminddb.Open(f.path); err == nil {
		if g.r != nil {
			_ = g.r.Close()
		}
		g.r, g.file = r, f
	}
	return g.r
}

// locate returns an IP's country and province codes ("" when unknown or a LAN address).
func (g *geoDB) locate(ip string) (country, province string) {
	p := net.ParseIP(ip)
	if p == nil || p.IsPrivate() || p.IsLoopback() {
		return "", ""
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	r := g.open(time.Minute)
	if r == nil {
		return "", ""
	}
	country, province, err := geoip.Lookup(r, p)
	if err != nil {
		return "", ""
	}
	return country, province
}

// edition tells a City database from a Country one ("" without a database).
func (g *geoDB) edition() string {
	path := g.path()
	if !fileExists(path) {
		return ""
	}
	if _, e := geoip.SourceOf(path); e != "" {
		return e
	}
	if geoip.IsCity(path) {
		return geoip.EditionCity
	}
	return geoip.EditionCountry
}

// provinces lists the provinces of the database in use. ready is false while a City
// database is still being read.
func (g *geoDB) provinces() (list map[string][]geoip.Province, ready bool) {
	if g.edition() != geoip.EditionCity {
		return nil, true
	}
	f, ok := statGeo(g.path())
	if !ok {
		return nil, true
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.listFile == f {
		return g.list, true
	}
	if !g.reading {
		g.reading = true
		go func() {
			l, err := geoip.Provinces(f.path)
			if err != nil {
				log.Printf("GeoIP provinces: %v", err)
			}
			g.mu.Lock()
			g.list, g.listFile, g.reading = l, f, false
			g.mu.Unlock()
		}()
	}
	return nil, false
}

// handleGeoIPProvinces lists the provinces the City database in use knows, by country, for
// the filter pickers. It holds nothing about this installation, so every user may read it.
func (h *Handler) handleGeoIPProvinces(w http.ResponseWriter, _ *http.Request) {
	list, ready := h.geo.provinces()
	if list == nil {
		list = map[string][]geoip.Province{}
	}
	middleware.JSONResponse(w, http.StatusOK, map[string]interface{}{"edition": h.geo.edition(), "ready": ready, "provinces": list})
}

func (h *Handler) handleProvinceFill(w http.ResponseWriter, _ *http.Request) {
	if h.reqlogReady(w) {
		middleware.JSONResponse(w, http.StatusOK, h.reqlog.Backfill())
	}
}

// handleStartProvinceFill looks up the province of past requests that have none.
func (h *Handler) handleStartProvinceFill(w http.ResponseWriter, r *http.Request) {
	if !h.reqlogReady(w) {
		return
	}
	if h.geo.edition() != geoip.EditionCity {
		middleware.ErrorResponse(w, http.StatusConflict, "provinces need a City database: download one in Threat Blocking → GeoIP")
		return
	}
	h.geo.mu.Lock()
	h.geo.open(0) // a database downloaded a moment ago is used right away
	h.geo.mu.Unlock()
	if err := h.reqlog.StartBackfill(); errors.Is(err, reqlog.ErrBackfillRunning) {
		middleware.ErrorResponse(w, http.StatusConflict, err.Error())
		return
	}
	h.auditLog(r, "requests_provinces", "Started filling in the provinces of past requests")
	middleware.JSONResponse(w, http.StatusOK, h.reqlog.Backfill())
}

func (h *Handler) handleCancelProvinceFill(w http.ResponseWriter, _ *http.Request) {
	if !h.reqlogReady(w) {
		return
	}
	h.reqlog.CancelBackfill()
	middleware.JSONResponse(w, http.StatusOK, h.reqlog.Backfill())
}
