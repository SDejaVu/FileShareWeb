package main

import (
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Client struct {
	IP, UA    string
	User      string
	First     time.Time
	Last      time.Time
	Requests  int
	Downloads int
	Bytes     int64
	LastPath  string
	active    int
	files     []string
}

type Transfer struct {
	ID       int64
	IP       string
	Share    string
	Path     string
	UA       string
	Size     int64
	Expected int64
	Ranged   bool
	Play     bool
	Mode     string // "" — файл как есть, remux / transcode — через FFmpeg
	StartSec float64
	Offset   int64
	Start    time.Time
	Sent     atomic.Int64
	canceled atomic.Bool

	lastSent int64
	speed    float64
}

type Tracker struct {
	mu        sync.Mutex
	clients   map[string]*Client
	transfers map[int64]*Transfer
	nextID    int64
	hosts     map[string]string
	plays     map[string]*playAgg
	store     *Store
	idle      func() time.Duration
	onPlay    func(*playAgg)
}

// playAgg собирает множество Range-запросов плеера к одному файлу в один «просмотр».
type playAgg struct {
	ip, share, path, ua string
	user                string
	host                string
	size, bytes, maxEnd int64
	stream              bool  // была потоковая отдача через FFmpeg: байты не отражают позицию
	pct                 int64 // позиция по сообщениям плеера, %
	start, last         time.Time
	active              int
}

const playIdle = 2 * time.Minute

func newTracker(st *Store, idle func() time.Duration) *Tracker {
	return &Tracker{
		clients:   map[string]*Client{},
		transfers: map[int64]*Transfer{},
		hosts:     map[string]string{},
		plays:     map[string]*playAgg{},
		store:     st,
		idle:      idle,
	}
}

// Host возвращает имя компьютера (обратный DNS), если уже известно.
func (t *Tracker) Host(ip string) string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.hosts[ip]
}

func (t *Tracker) resolve(ip string) {
	if _, ok := t.hosts[ip]; ok {
		return
	}
	t.hosts[ip] = ""
	go func() {
		names, err := net.LookupAddr(ip)
		if err != nil || len(names) == 0 {
			return
		}
		t.mu.Lock()
		t.hosts[ip] = strings.TrimSuffix(names[0], ".")
		t.mu.Unlock()
	}()
}

// Touch регистрирует запрос клиента.
func (t *Tracker) Touch(ip, ua, what, user string) {
	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	c := t.clients[ip]
	if c != nil && c.active == 0 && now.Sub(c.Last) > t.idle() {
		t.closeSession(c, c.Last)
		c = nil
	}
	if c == nil {
		c = &Client{IP: ip, First: now}
		t.clients[ip] = c
		t.resolve(ip)
	}
	c.Last = now
	c.Requests++
	if ua != "" {
		c.UA = ua
	}
	if what != "" {
		c.LastPath = what
	}
	if user != "" {
		c.User = user
	}
}

// PlayProgress — плеер сообщает, до какого места (%) досмотрен файл.
func (t *Tracker) PlayProgress(ip, share, p, ua string, size, pct int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	k := ip + "|" + share + "|" + p
	pa := t.plays[k]
	if pa == nil {
		now := time.Now()
		pa = &playAgg{ip: ip, share: share, path: p, ua: ua, size: size, start: now, last: now}
		if c := t.clients[ip]; c != nil {
			pa.user = c.User
		}
		t.plays[k] = pa
	}
	if pct > pa.pct {
		pa.pct = pct
	}
	pa.last = time.Now()
}

// SetUser запоминает, под каким именем вошёл клиент с этого IP.
func (t *Tracker) SetUser(ip, user string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if c := t.clients[ip]; c != nil {
		c.User = user
	}
}

func (t *Tracker) closeSession(c *Client, end time.Time) {
	delete(t.clients, c.IP)
	t.store.Session(SessionRec{
		T: end, Start: c.First, IP: c.IP, Host: t.hosts[c.IP], User: c.User, UA: c.UA,
		Requests: c.Requests, Downloads: c.Downloads, Bytes: c.Bytes, Files: c.files,
	})
}

func (t *Tracker) Begin(ip, share, p, ua string, size int64, ranged, play bool) *Transfer {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.nextID++
	tr := &Transfer{ID: t.nextID, IP: ip, Share: share, Path: p, UA: ua, Size: size, Expected: size, Ranged: ranged, Play: play, Start: time.Now()}
	t.transfers[tr.ID] = tr
	if play {
		k := ip + "|" + share + "|" + p
		pa := t.plays[k]
		if pa == nil {
			pa = &playAgg{ip: ip, share: share, path: p, ua: ua, size: size, start: tr.Start}
			if c := t.clients[ip]; c != nil {
				pa.user = c.User
			}
			t.plays[k] = pa
		}
		pa.active++
		pa.last = tr.Start
	}
	if c := t.clients[ip]; c != nil {
		c.active++
	}
	return tr
}

func (t *Tracker) End(tr *Transfer) {
	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.transfers, tr.ID)
	sent := tr.Sent.Load()
	if tr.Play {
		if pa := t.plays[tr.IP+"|"+tr.Share+"|"+tr.Path]; pa != nil {
			pa.active--
			pa.last = now
			pa.bytes += sent
			if tr.Mode != "" {
				pa.stream = true
			}
			if e := tr.Offset + sent; e > pa.maxEnd {
				pa.maxEnd = e
			}
		}
	}
	if c := t.clients[tr.IP]; c != nil {
		c.active--
		c.Last = now
		if !tr.Play {
			c.Downloads++
		}
		c.Bytes += sent
		name := tr.Share + "/" + strings.TrimPrefix(tr.Path, "/")
		if len(c.files) < 100 && (len(c.files) == 0 || c.files[len(c.files)-1] != name) {
			c.files = append(c.files, name)
		}
	}
}

func (t *Tracker) Cancel(id int64) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if tr := t.transfers[id]; tr != nil {
		tr.canceled.Store(true)
		return true
	}
	return false
}

func (t *Tracker) CancelIP(ip string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, tr := range t.transfers {
		if tr.IP == ip {
			tr.canceled.Store(true)
		}
	}
}

// loop считает скорость и закрывает простаивающие сеансы.
func (t *Tracker) loop(stop <-chan struct{}) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	n := 0
	for {
		select {
		case <-stop:
			return
		case now := <-tick.C:
			t.mu.Lock()
			for _, tr := range t.transfers {
				s := tr.Sent.Load()
				inst := float64(s - tr.lastSent)
				tr.lastSent = s
				if tr.speed == 0 {
					tr.speed = inst
				} else {
					tr.speed = tr.speed*0.6 + inst*0.4
				}
				if c := t.clients[tr.IP]; c != nil {
					c.Last = now
				}
				if tr.Play {
					if pa := t.plays[tr.IP+"|"+tr.Share+"|"+tr.Path]; pa != nil {
						pa.last = now
						if e := tr.Offset + s; e > pa.maxEnd {
							pa.maxEnd = e
						}
					}
				}
			}
			n++
			if n%15 == 0 {
				for k, pa := range t.plays {
					if pa.active <= 0 && now.Sub(pa.last) > playIdle {
						delete(t.plays, k)
						pa.host = t.hosts[pa.ip]
						if t.onPlay != nil {
							t.onPlay(pa)
						}
					}
				}
				for _, c := range t.clients {
					if c.active == 0 && now.Sub(c.Last) > t.idle() {
						t.closeSession(c, c.Last)
					}
				}
			}
			t.mu.Unlock()
		}
	}
}

func (t *Tracker) FlushAll() {
	t.mu.Lock()
	defer t.mu.Unlock()
	for k, pa := range t.plays {
		delete(t.plays, k)
		pa.host = t.hosts[pa.ip]
		if t.onPlay != nil {
			t.onPlay(pa)
		}
	}
	for _, c := range t.clients {
		t.closeSession(c, time.Now())
	}
}

type ClientView struct {
	IP        string    `json:"ip"`
	Host      string    `json:"host"`
	User      string    `json:"user"`
	UA        string    `json:"ua"`
	First     time.Time `json:"first"`
	Last      time.Time `json:"last"`
	Requests  int       `json:"requests"`
	Downloads int       `json:"downloads"`
	Bytes     int64     `json:"bytes"`
	Active    int       `json:"active"`
	LastPath  string    `json:"last_path"`
}

type TransferView struct {
	ID       int64     `json:"id"`
	IP       string    `json:"ip"`
	Host     string    `json:"host"`
	User     string    `json:"user"`
	Share    string    `json:"share"`
	Path     string    `json:"path"`
	UA       string    `json:"ua"`
	Size     int64     `json:"size"`
	Expected int64     `json:"expected"`
	Sent     int64     `json:"sent"`
	Ranged   bool      `json:"ranged"`
	Play     bool      `json:"play"`
	Mode     string    `json:"mode"`
	StartSec float64   `json:"start_sec"`
	Offset   int64     `json:"offset"`
	Start    time.Time `json:"start"`
	Speed    float64   `json:"speed"`
}

func (t *Tracker) Snapshot() ([]ClientView, []TransferView) {
	t.mu.Lock()
	defer t.mu.Unlock()
	cs := make([]ClientView, 0, len(t.clients))
	for _, c := range t.clients {
		cs = append(cs, ClientView{c.IP, t.hosts[c.IP], c.User, c.UA, c.First, c.Last, c.Requests, c.Downloads, c.Bytes, c.active, c.LastPath})
	}
	sort.Slice(cs, func(i, j int) bool { return cs[i].Last.After(cs[j].Last) })
	ts := make([]TransferView, 0, len(t.transfers))
	for _, tr := range t.transfers {
		user := ""
		if c := t.clients[tr.IP]; c != nil {
			user = c.User
		}
		ts = append(ts, TransferView{tr.ID, tr.IP, t.hosts[tr.IP], user, tr.Share, tr.Path, tr.UA, tr.Size, tr.Expected, tr.Sent.Load(), tr.Ranged, tr.Play, tr.Mode, tr.StartSec, tr.Offset, tr.Start, tr.speed})
	}
	sort.Slice(ts, func(i, j int) bool { return ts[i].Start.Before(ts[j].Start) })
	return cs, ts
}
