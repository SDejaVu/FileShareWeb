package main

import (
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"
)

const (
	serviceName = "FileShareWeb"
	version     = "1.4.0"
)

func logf(format string, a ...any) { log.Printf(format, a...) }

type App struct {
	cfgPath string
	mu      sync.RWMutex
	cfg     Config
	allow   []*net.IPNet
	deny    []*net.IPNet

	store   *Store
	trk     *Tracker
	started time.Time
	stop    chan struct{}

	srvMu sync.Mutex
	pub   *http.Server
	adm   *http.Server

	authMu   sync.Mutex
	goodAuth string

	tc         *Transcoder
	caddy      *Caddy
	basicCache basicCache
	limiter    loginLimiter
}

func newApp() (*App, error) {
	dir := dataDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	a := &App{cfgPath: filepath.Join(dir, "config.json"), stop: make(chan struct{})}
	cfg, err := loadConfig(a.cfgPath)
	if err != nil {
		return nil, err
	}
	if err := a.setConfig(cfg); err != nil {
		return nil, err
	}
	a.store, err = newStore(filepath.Join(dir, "history"))
	if err != nil {
		return nil, err
	}
	a.trk = newTracker(a.store, func() time.Duration {
		return time.Duration(a.conf().IdleMinutes) * time.Minute
	})
	a.trk.onPlay = a.writePlay
	a.tc = &Transcoder{slots: make(chan struct{}, a.conf().TranscodeMax)}
	a.caddy = newCaddy()
	return a, nil
}

func (a *App) conf() Config {
	a.mu.RLock()
	defer a.mu.RUnlock()
	c := a.cfg
	c.Shares = make([]Share, len(a.cfg.Shares))
	for i, s := range a.cfg.Shares {
		s.Users = append([]string(nil), s.Users...)
		c.Shares[i] = s
	}
	c.Users = append([]User(nil), a.cfg.Users...)
	c.AllowNets = append([]string(nil), a.cfg.AllowNets...)
	c.DenyNets = append([]string(nil), a.cfg.DenyNets...)
	return c
}

func (a *App) setConfig(c Config) error {
	c.normalize()
	allow, err := parseNets(c.AllowNets)
	if err != nil {
		return err
	}
	deny, err := parseNets(c.DenyNets)
	if err != nil {
		return err
	}
	a.mu.Lock()
	a.cfg, a.allow, a.deny = c, allow, deny
	a.mu.Unlock()
	return nil
}

func (a *App) saveConfig(c Config) error {
	if err := a.setConfig(c); err != nil {
		return err
	}
	return saveConfig(a.cfgPath, a.conf())
}

func (a *App) ipAllowed(ip net.IP) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	for _, n := range a.deny {
		if n.Contains(ip) {
			return false
		}
	}
	if len(a.allow) == 0 {
		return true
	}
	for _, n := range a.allow {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func (a *App) listen(addr string, h http.Handler) (*http.Server, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("не удалось открыть %s: %w", addr, err)
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 20 * time.Second, IdleTimeout: 2 * time.Minute}
	go func() {
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			logf("сервер %s: %v", addr, err)
		}
	}()
	return srv, nil
}

func (a *App) restartPublic() error {
	a.srvMu.Lock()
	defer a.srvMu.Unlock()
	if a.pub != nil {
		a.pub.Close()
	}
	srv, err := a.listen(a.conf().PublicAddr, a.publicHandler())
	a.pub = srv
	if err == nil {
		logf("раздача файлов: %s", a.conf().PublicAddr)
	}
	return err
}

func (a *App) restartAdmin() error {
	a.srvMu.Lock()
	defer a.srvMu.Unlock()
	if a.adm != nil {
		a.adm.Close()
	}
	srv, err := a.listen(a.conf().AdminAddr, a.adminHandler())
	a.adm = srv
	if err == nil {
		logf("панель управления: %s", a.conf().AdminAddr)
	}
	return err
}

func (a *App) Start() error {
	a.started = time.Now()
	logf("FileShare Web %s, данные: %s", version, dataDir())
	if err := a.restartPublic(); err != nil {
		return err
	}
	if err := a.restartAdmin(); err != nil {
		return err
	}
	if c := a.conf(); c.HTTPS.Enabled {
		go func() {
			if err := a.caddy.Apply(c); err != nil {
				logf("HTTPS (Caddy): %v", err)
			}
		}()
	}
	go a.trk.loop(a.stop)
	go a.tc.Detect(a.conf())
	go func() {
		a.store.Cleanup(a.conf().HistoryDays)
		t := time.NewTicker(6 * time.Hour)
		defer t.Stop()
		for {
			select {
			case <-a.stop:
				return
			case <-t.C:
				a.store.Cleanup(a.conf().HistoryDays)
			}
		}
	}()
	return nil
}

func (a *App) Stop() {
	close(a.stop)
	a.caddy.Stop()
	a.srvMu.Lock()
	if a.pub != nil {
		a.pub.Close()
	}
	if a.adm != nil {
		a.adm.Close()
	}
	a.srvMu.Unlock()
	time.Sleep(200 * time.Millisecond) // дать обработчикам записать события
	a.trk.FlushAll()
	logf("остановлено")
}

// httpsFirewall открывает (или закрывает) порты HTTPS в брандмауэре.
func httpsFirewall(c Config) {
	on := c.HTTPS.Enabled
	firewallRule("https", strconv.Itoa(c.HTTPS.HTTPSPort), on)
	firewallRule("http", strconv.Itoa(c.HTTPS.HTTPPort), on)
}

// localIPs — адреса этого компьютера для показа ссылок.
func localIPs() []string {
	var out []string
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := i.Addrs()
		for _, ad := range addrs {
			if n, ok := ad.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLinkLocalUnicast() {
				out = append(out, n.IP.String())
			}
		}
	}
	return out
}
