package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Event — одно действие клиента (просмотр папки, скачивание, отказ).
type Event struct {
	T        time.Time `json:"t"`
	Type     string    `json:"type"` // browse | download | denied | notfound
	IP       string    `json:"ip"`
	Host     string    `json:"host,omitempty"`
	User     string    `json:"user,omitempty"`
	Share    string    `json:"share,omitempty"`
	Path     string    `json:"path,omitempty"`
	Status   int       `json:"status,omitempty"`
	Bytes    int64     `json:"bytes,omitempty"`
	Size     int64     `json:"size,omitempty"`
	DurMs    int64     `json:"dur_ms,omitempty"`
	Complete bool      `json:"complete,omitempty"`
	Ranged   bool      `json:"ranged,omitempty"`
	Canceled bool      `json:"canceled,omitempty"`
	Pos      int64     `json:"pos,omitempty"` // для play: до какого места (%) просмотрен файл
	UA       string    `json:"ua,omitempty"`
}

// SessionRec — одно подключение (сеанс) клиента: от первого запроса до простоя.
type SessionRec struct {
	T         time.Time `json:"t"` // время окончания
	Start     time.Time `json:"start"`
	IP        string    `json:"ip"`
	Host      string    `json:"host,omitempty"`
	User      string    `json:"user,omitempty"`
	UA        string    `json:"ua,omitempty"`
	Requests  int       `json:"requests"`
	Downloads int       `json:"downloads"`
	Bytes     int64     `json:"bytes"`
	Files     []string  `json:"files,omitempty"`
}

type Store struct {
	dir string
	mu  sync.Mutex
}

func newStore(dir string) (*Store, error) {
	return &Store{dir: dir}, os.MkdirAll(dir, 0o755)
}

func (s *Store) file(kind string, day time.Time) string {
	return filepath.Join(s.dir, kind+"-"+day.Format("2006-01-02")+".jsonl")
}

func (s *Store) append(kind string, t time.Time, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		return
	}
	b = append(b, '\n')
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := os.OpenFile(s.file(kind, t), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		logf("журнал: %v", err)
		return
	}
	f.Write(b)
	f.Close()
}

func (s *Store) Event(e Event)        { s.append("events", e.T, e) }
func (s *Store) Session(r SessionRec) { s.append("sessions", r.T, r) }

type lineHead struct {
	T  time.Time `json:"t"`
	IP string    `json:"ip"`
	Ty string    `json:"type"`
}

// scan проходит записи от новых к старым в диапазоне [from, to].
func (s *Store) scan(kind string, from, to time.Time, fn func(line []byte, h lineHead) bool) {
	from = from.In(time.Local)
	to = to.In(time.Local)
	day := time.Date(to.Year(), to.Month(), to.Day(), 0, 0, 0, 0, time.Local)
	first := time.Date(from.Year(), from.Month(), from.Day(), 0, 0, 0, 0, time.Local)
	for !day.Before(first) {
		s.mu.Lock()
		data, err := os.ReadFile(s.file(kind, day))
		s.mu.Unlock()
		if err == nil {
			lines := bytes.Split(bytes.TrimRight(data, "\n"), []byte{'\n'})
			for i := len(lines) - 1; i >= 0; i-- {
				ln := lines[i]
				if len(ln) == 0 {
					continue
				}
				var h lineHead
				if json.Unmarshal(ln, &h) != nil {
					continue
				}
				if h.T.Before(from) || h.T.After(to) {
					continue
				}
				if !fn(ln, h) {
					return
				}
			}
		}
		day = day.AddDate(0, 0, -1)
	}
}

type Query struct {
	Kind  string
	From  time.Time
	To    time.Time
	Text  string
	IP    string
	Type  string
	Limit int
}

func (s *Store) Query(q Query) []json.RawMessage {
	out := []json.RawMessage{}
	text := strings.ToLower(q.Text)
	s.scan(q.Kind, q.From, q.To, func(ln []byte, h lineHead) bool {
		if q.IP != "" && h.IP != q.IP {
			return true
		}
		if q.Type != "" && h.Ty != q.Type {
			return true
		}
		if text != "" && !strings.Contains(strings.ToLower(string(ln)), text) {
			return true
		}
		out = append(out, json.RawMessage(append([]byte(nil), ln...)))
		return q.Limit <= 0 || len(out) < q.Limit
	})
	return out
}

type statItem struct {
	Key   string `json:"key"`
	Host  string `json:"host,omitempty"`
	Count int    `json:"count"`
	Bytes int64  `json:"bytes"`
}

type dayStat struct {
	Day       string `json:"day"`
	Downloads int    `json:"downloads"`
	Plays     int    `json:"plays"`
	Bytes     int64  `json:"bytes"`
	Sessions  int    `json:"sessions"`
	Clients   int    `json:"clients"`
}

type Stats struct {
	Downloads int        `json:"downloads"`
	Plays     int        `json:"plays"`
	Bytes     int64      `json:"bytes"`
	Sessions  int        `json:"sessions"`
	Clients   int        `json:"clients"`
	TopFiles  []statItem `json:"top_files"`
	TopIPs    []statItem `json:"top_ips"`
	Days      []dayStat  `json:"days"`
}

func (s *Store) Stats(from, to time.Time) Stats {
	files := map[string]*statItem{}
	ips := map[string]*statItem{}
	days := map[string]*dayStat{}
	dayIPs := map[string]map[string]bool{}
	allIPs := map[string]bool{}
	getDay := func(t time.Time) *dayStat {
		k := t.In(time.Local).Format("2006-01-02")
		if days[k] == nil {
			days[k] = &dayStat{Day: k}
			dayIPs[k] = map[string]bool{}
		}
		return days[k]
	}
	var st Stats
	s.scan("events", from, to, func(ln []byte, h lineHead) bool {
		if h.Ty != "download" && h.Ty != "play" {
			return true
		}
		var e Event
		if json.Unmarshal(ln, &e) != nil {
			return true
		}
		if e.Type == "play" {
			st.Plays++
		} else {
			st.Downloads++
		}
		st.Bytes += e.Bytes
		k := e.Share + "/" + strings.TrimPrefix(e.Path, "/")
		if files[k] == nil {
			files[k] = &statItem{Key: k}
		}
		files[k].Count++
		files[k].Bytes += e.Bytes
		if ips[e.IP] == nil {
			ips[e.IP] = &statItem{Key: e.IP}
		}
		ips[e.IP].Count++
		ips[e.IP].Bytes += e.Bytes
		if e.Host != "" {
			ips[e.IP].Host = e.Host
		}
		d := getDay(e.T)
		if e.Type == "play" {
			d.Plays++
		} else {
			d.Downloads++
		}
		d.Bytes += e.Bytes
		return true
	})
	s.scan("sessions", from, to, func(ln []byte, h lineHead) bool {
		st.Sessions++
		allIPs[h.IP] = true
		d := getDay(h.T)
		d.Sessions++
		dayIPs[d.Day][h.IP] = true
		return true
	})
	st.Clients = len(allIPs)
	top := func(m map[string]*statItem) []statItem {
		l := make([]statItem, 0, len(m))
		for _, v := range m {
			l = append(l, *v)
		}
		sort.Slice(l, func(i, j int) bool {
			if l[i].Count != l[j].Count {
				return l[i].Count > l[j].Count
			}
			return l[i].Bytes > l[j].Bytes
		})
		if len(l) > 20 {
			l = l[:20]
		}
		return l
	}
	st.TopFiles = top(files)
	st.TopIPs = top(ips)
	// непрерывная шкала дней
	for d := from.In(time.Local); !d.After(to); d = d.AddDate(0, 0, 1) {
		ds := getDay(d)
		ds.Clients = len(dayIPs[ds.Day])
		st.Days = append(st.Days, *ds)
	}
	return st
}

// Cleanup удаляет журналы старше days дней.
func (s *Store) Cleanup(days int) {
	cut := time.Now().AddDate(0, 0, -days)
	ents, _ := os.ReadDir(s.dir)
	for _, e := range ents {
		n := e.Name()
		i := strings.LastIndex(n, "-")
		if i < 0 || !strings.HasSuffix(n, ".jsonl") || len(n) < 16 {
			continue
		}
		d, err := time.ParseInLocation("2006-01-02", n[len(n)-16:len(n)-6], time.Local)
		if err == nil && d.Before(cut) {
			os.Remove(filepath.Join(s.dir, n))
		}
	}
}
