package main

import (
	"crypto/subtle"
	_ "embed"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

//go:embed admin.html
var adminHTML []byte

func (a *App) adminAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := a.conf()
		if c.AdminPassHash == "" {
			ip := net.ParseIP(clientIP(r))
			if ip == nil || !ip.IsLoopback() {
				http.Error(w, "Пароль администратора не задан: вход разрешён только с этого компьютера (http://127.0.0.1)", http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		h := r.Header.Get("Authorization")
		a.authMu.Lock()
		cached := a.goodAuth
		a.authMu.Unlock()
		if h != "" && cached != "" && subtle.ConstantTimeCompare([]byte(h), []byte(cached)) == 1 {
			next.ServeHTTP(w, r)
			return
		}
		u, p, ok := r.BasicAuth()
		if ok && u == c.AdminUser && checkPassword(c.AdminPassHash, p) {
			a.authMu.Lock()
			a.goodAuth = h
			a.authMu.Unlock()
			next.ServeHTTP(w, r)
			return
		}
		if ok {
			logf("неудачный вход в панель с %s (пользователь %q)", clientIP(r), u)
			time.Sleep(time.Second)
		}
		w.Header().Set("WWW-Authenticate", `Basic realm="FileShare Web", charset="UTF-8"`)
		http.Error(w, "Требуется вход", http.StatusUnauthorized)
	})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(v)
}

func jsonErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func parseRange(r *http.Request) (time.Time, time.Time) {
	now := time.Now()
	to := now
	from := now.AddDate(0, 0, -7)
	if s := r.URL.Query().Get("from"); s != "" {
		if t, err := time.ParseInLocation("2006-01-02", s, time.Local); err == nil {
			from = t
		}
	}
	if s := r.URL.Query().Get("to"); s != "" {
		if t, err := time.ParseInLocation("2006-01-02", s, time.Local); err == nil {
			to = t.Add(24*time.Hour - time.Nanosecond)
		}
	}
	return from, to
}

func (a *App) adminHandler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Write(adminHTML)
	})

	mux.HandleFunc("GET /favicon.ico", serveFavicon)
	mux.HandleFunc("GET /favicon.svg", serveFavicon)

	mux.HandleFunc("GET /api/status", func(w http.ResponseWriter, r *http.Request) {
		c := a.conf()
		clients, transfers := a.trk.Snapshot()
		var urls []string
		port := portOf(c.PublicAddr)
		h, _, _ := net.SplitHostPort(c.PublicAddr)
		if h == "" || h == "0.0.0.0" || h == "::" {
			for _, ip := range localIPs() {
				urls = append(urls, "http://"+ip+":"+port+"/")
			}
		} else {
			urls = append(urls, "http://"+net.JoinHostPort(h, port)+"/")
		}
		if c.HTTPS.Enabled {
			u := "https://" + c.HTTPS.Domain + "/"
			if c.HTTPS.HTTPSPort != 443 {
				u = "https://" + c.HTTPS.Domain + ":" + strconv.Itoa(c.HTTPS.HTTPSPort) + "/"
			}
			urls = append([]string{u}, urls...)
		}
		dayStart := time.Now().Truncate(time.Hour)
		dayStart = time.Date(dayStart.Year(), dayStart.Month(), dayStart.Day(), 0, 0, 0, 0, time.Local)
		st := a.store.Stats(dayStart, time.Now())
		hostname, _ := os.Hostname()
		writeJSON(w, map[string]any{
			"version": version, "hostname": hostname, "started": a.started, "now": time.Now(),
			"title": c.Title, "urls": urls, "shares": c.Shares, "no_password": c.AdminPassHash == "",
			"clients": clients, "transfers": transfers, "transcode": a.tc.Info(),
			"today": map[string]any{"downloads": st.Downloads, "plays": st.Plays, "bytes": st.Bytes, "sessions": st.Sessions + len(clients)},
		})
	})

	mux.HandleFunc("GET /api/history", func(w http.ResponseWriter, r *http.Request) {
		from, to := parseRange(r)
		q := r.URL.Query()
		kind := q.Get("kind")
		if kind != "sessions" {
			kind = "events"
		}
		limit, _ := strconv.Atoi(q.Get("limit"))
		if limit <= 0 || limit > 5000 {
			limit = 500
		}
		rows := a.store.Query(Query{Kind: kind, From: from, To: to, Text: q.Get("q"), IP: q.Get("ip"), Type: q.Get("type"), Limit: limit})
		writeJSON(w, map[string]any{"rows": rows, "limit": limit})
	})

	mux.HandleFunc("GET /api/stats", func(w http.ResponseWriter, r *http.Request) {
		from, to := parseRange(r)
		writeJSON(w, a.store.Stats(from, to))
	})

	mux.HandleFunc("GET /api/export", func(w http.ResponseWriter, r *http.Request) {
		from, to := parseRange(r)
		q := r.URL.Query()
		kind := q.Get("kind")
		if kind != "sessions" {
			kind = "events"
		}
		rows := a.store.Query(Query{Kind: kind, From: from, To: to, Text: q.Get("q"), IP: q.Get("ip"), Type: q.Get("type")})
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", contentDisposition("attachment", fmt.Sprintf("%s_%s_%s.csv", kind, from.Format("2006-01-02"), to.Format("2006-01-02"))))
		w.Write([]byte("\xEF\xBB\xBF"))
		cw := csv.NewWriter(w)
		cw.Comma = ';'
		ts := func(t time.Time) string { return t.In(time.Local).Format("02.01.2006 15:04:05") }
		if kind == "sessions" {
			cw.Write([]string{"Начало", "Конец", "IP", "Компьютер", "Пользователь", "Запросов", "Скачиваний", "Байт", "Файлы", "Браузер"})
			for _, raw := range rows {
				var s SessionRec
				json.Unmarshal(raw, &s)
				cw.Write([]string{ts(s.Start), ts(s.T), s.IP, s.Host, s.User, strconv.Itoa(s.Requests), strconv.Itoa(s.Downloads), strconv.FormatInt(s.Bytes, 10), strings.Join(s.Files, " | "), s.UA})
			}
		} else {
			cw.Write([]string{"Время", "Тип", "IP", "Компьютер", "Пользователь", "Папка", "Путь", "Код", "Передано байт", "Размер файла", "Длительность, с", "Полностью", "Браузер"})
			for _, raw := range rows {
				var e Event
				json.Unmarshal(raw, &e)
				full := ""
				if e.Type == "download" {
					full = map[bool]string{true: "да", false: "нет"}[e.Complete]
				} else if e.Type == "play" {
					full = fmt.Sprintf("просмотрено до %d%%", e.Pos)
				}
				cw.Write([]string{ts(e.T), e.Type, e.IP, e.Host, e.User, e.Share, e.Path, strconv.Itoa(e.Status), strconv.FormatInt(e.Bytes, 10), strconv.FormatInt(e.Size, 10), fmt.Sprintf("%.1f", float64(e.DurMs)/1000), full, e.UA})
			}
		}
		cw.Flush()
	})

	mux.HandleFunc("GET /api/config", func(w http.ResponseWriter, r *http.Request) {
		c := a.conf()
		c.normalize()
		c.AdminPassHash = ""
		c.Secret = ""
		for i := range c.Users {
			c.Users[i].PassHash = ""
		}
		writeJSON(w, map[string]any{"config": c, "data_dir": dataDir(), "os": runtime.GOOS, "transcode": a.tc.Info()})
	})

	mux.HandleFunc("POST /api/config", func(w http.ResponseWriter, r *http.Request) {
		var in Config
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			jsonErr(w, 400, "неверные данные")
			return
		}
		old := a.conf()
		in.AdminPassHash = old.AdminPassHash
		in.Users = old.Users
		in.Secret = old.Secret
		in.HTTPS = old.HTTPS // меняется отдельно: POST /api/https
		if in.AdminUser == "" {
			in.AdminUser = old.AdminUser
		}
		if err := validateAddr(in.PublicAddr); err != nil {
			jsonErr(w, 400, "Адрес раздачи: "+err.Error())
			return
		}
		if err := validateAddr(in.AdminAddr); err != nil {
			jsonErr(w, 400, "Адрес панели: "+err.Error())
			return
		}
		if portOf(in.PublicAddr) == portOf(in.AdminAddr) {
			jsonErr(w, 400, "Порты раздачи и панели должны различаться")
			return
		}
		if err := validateHTTPS(in.HTTPS, in); err != nil {
			jsonErr(w, 400, "Конфликт с HTTPS: "+err.Error())
			return
		}
		seen := map[string]bool{}
		for i, s := range in.Shares {
			s.Name = strings.TrimSpace(s.Name)
			s.Path = strings.TrimSpace(s.Path)
			if s.Name == "" || strings.ContainsAny(s.Name, `/\?#%:*"<>|`) {
				jsonErr(w, 400, fmt.Sprintf("Недопустимое имя папки «%s»", s.Name))
				return
			}
			if seen[strings.ToLower(s.Name)] {
				jsonErr(w, 400, fmt.Sprintf("Имя «%s» используется дважды", s.Name))
				return
			}
			seen[strings.ToLower(s.Name)] = true
			if st, err := os.Stat(s.Path); err != nil || !st.IsDir() {
				jsonErr(w, 400, fmt.Sprintf("Папка не найдена: %s", s.Path))
				return
			}
			if abs, err := filepath.Abs(s.Path); err == nil {
				s.Path = abs
			}
			var users []string
			for _, u := range s.Users {
				if uu, ok := findUserIn(old.Users, u); ok {
					users = append(users, uu.Name)
				}
			}
			if len(s.Users) > 0 && len(users) == 0 {
				jsonErr(w, 400, fmt.Sprintf("У закрытой папки «%s» не выбран ни один пользователь", s.Name))
				return
			}
			s.Users = users
			in.Shares[i] = s
		}
		if _, err := parseNets(in.AllowNets); err != nil {
			jsonErr(w, 400, err.Error())
			return
		}
		if _, err := parseNets(in.DenyNets); err != nil {
			jsonErr(w, 400, err.Error())
			return
		}
		if in.FFmpegPath = strings.Trim(strings.TrimSpace(in.FFmpegPath), `"`); in.FFmpegPath != "" {
			if st, err := os.Stat(in.FFmpegPath); err != nil || st.IsDir() {
				jsonErr(w, 400, "Файл FFmpeg не найден: "+in.FFmpegPath)
				return
			}
		}
		if in.TranscodeMax > 32 {
			in.TranscodeMax = 32
		}
		if err := a.saveConfig(in); err != nil {
			jsonErr(w, 500, err.Error())
			return
		}
		nc := a.conf()
		if nc.FFmpegPath != old.FFmpegPath || nc.TranscodeEncoder != old.TranscodeEncoder || nc.TranscodeMax != old.TranscodeMax {
			go a.tc.Detect(nc)
		}
		msg := "Сохранено"
		if in.PublicAddr != old.PublicAddr {
			if err := a.restartPublic(); err != nil {
				a.saveConfig(func() Config { c := a.conf(); c.PublicAddr = old.PublicAddr; return c }())
				a.restartPublic()
				jsonErr(w, 400, err.Error()+" — оставлен прежний адрес")
				return
			}
			firewallRule("public", portOf(in.PublicAddr), true)
			if nc := a.conf(); nc.HTTPS.Enabled {
				go a.caddy.Apply(nc) // Caddy должен проксировать на новый порт
			}
		}
		if in.AdminAddr != old.AdminAddr {
			firewallRule("admin", portOf(in.AdminAddr), !isLoopbackAddr(in.AdminAddr))
			msg = "Сохранено. Панель переезжает на новый адрес: " + in.AdminAddr
			go func() {
				time.Sleep(700 * time.Millisecond)
				if err := a.restartAdmin(); err != nil {
					logf("не удалось перезапустить панель: %v, возврат к %s", err, old.AdminAddr)
					c := a.conf()
					c.AdminAddr = old.AdminAddr
					a.saveConfig(c)
					a.restartAdmin()
				}
			}()
		}
		writeJSON(w, map[string]string{"ok": msg})
	})

	mux.HandleFunc("GET /api/https", func(w http.ResponseWriter, r *http.Request) {
		c := a.conf()
		writeJSON(w, map[string]any{"https": c.HTTPS, "status": a.caddy.Status(c), "public_port": portOf(c.PublicAddr)})
	})

	mux.HandleFunc("POST /api/https", func(w http.ResponseWriter, r *http.Request) {
		var in HTTPSConfig
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			jsonErr(w, 400, "неверные данные")
			return
		}
		c := a.conf()
		c.HTTPS = in
		c.normalize()
		if err := validateHTTPS(c.HTTPS, c); err != nil {
			jsonErr(w, 400, err.Error())
			return
		}
		if c.HTTPS.Enabled && caddyExe() == "" {
			jsonErr(w, 400, "caddy.exe не найден рядом с fileshare.exe — переустановите FileShare Web")
			return
		}
		if err := a.saveConfig(c); err != nil {
			jsonErr(w, 500, err.Error())
			return
		}
		httpsFirewall(c)
		if err := a.caddy.Apply(a.conf()); err != nil {
			jsonErr(w, 400, "Настройки сохранены, но Caddy не запустился: "+err.Error())
			return
		}
		if !c.HTTPS.Enabled {
			writeJSON(w, map[string]string{"ok": "HTTPS выключен"})
			return
		}
		msg := "HTTPS включён. Caddy получает сертификат для " + c.HTTPS.Domain + " — обычно это занимает до минуты."
		if findCert(c.HTTPS.Domain) != nil {
			msg = "HTTPS включён, сертификат для " + c.HTTPS.Domain + " уже получен"
		}
		writeJSON(w, map[string]string{"ok": msg})
	})

	mux.HandleFunc("POST /api/password", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ User, Password string }
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil || len(in.Password) < 6 {
			jsonErr(w, 400, "Пароль должен быть не короче 6 символов")
			return
		}
		c := a.conf()
		if strings.TrimSpace(in.User) != "" {
			c.AdminUser = strings.TrimSpace(in.User)
		}
		c.AdminPassHash = hashPassword(in.Password)
		if err := a.saveConfig(c); err != nil {
			jsonErr(w, 500, err.Error())
			return
		}
		a.authMu.Lock()
		a.goodAuth = ""
		a.authMu.Unlock()
		writeJSON(w, map[string]string{"ok": "Пароль изменён"})
	})

	mux.HandleFunc("POST /api/users/set", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Name, Password, Note string }
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			jsonErr(w, 400, "неверные данные")
			return
		}
		in.Name = strings.TrimSpace(in.Name)
		if in.Name == "" || len([]rune(in.Name)) > 64 || strings.ContainsAny(in.Name, ":/\\\"<>|") {
			jsonErr(w, 400, "Недопустимое имя пользователя (нельзя : / \\ \" < > |)")
			return
		}
		c := a.conf()
		u, exists := findUserIn(c.Users, in.Name)
		if !exists && len(in.Password) < 4 {
			jsonErr(w, 400, "Пароль должен быть не короче 4 символов")
			return
		}
		if in.Password != "" && len(in.Password) < 4 {
			jsonErr(w, 400, "Пароль должен быть не короче 4 символов")
			return
		}
		if !exists {
			u = User{Name: in.Name}
		}
		if in.Password != "" {
			u.PassHash = hashPassword(in.Password)
		}
		u.Note = strings.TrimSpace(in.Note)
		found := false
		for i := range c.Users {
			if strings.EqualFold(c.Users[i].Name, in.Name) {
				c.Users[i] = u
				found = true
			}
		}
		if !found {
			c.Users = append(c.Users, u)
		}
		if err := a.saveConfig(c); err != nil {
			jsonErr(w, 500, err.Error())
			return
		}
		msg := "Пользователь «" + u.Name + "» добавлен"
		if exists {
			msg = "Пользователь «" + u.Name + "» изменён"
		}
		writeJSON(w, map[string]string{"ok": msg})
	})

	mux.HandleFunc("POST /api/users/delete", func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		c := a.conf()
		users := c.Users[:0]
		for _, u := range c.Users {
			if !strings.EqualFold(u.Name, name) {
				users = append(users, u)
			}
		}
		c.Users = users
		var orphan []string
		for i, sh := range c.Shares {
			if len(sh.Users) == 0 {
				continue
			}
			var keep []string
			for _, u := range sh.Users {
				if !strings.EqualFold(u, name) {
					keep = append(keep, u)
				}
			}
			if len(keep) == 0 {
				orphan = append(orphan, sh.Name)
			}
			c.Shares[i].Users = keep
		}
		if len(orphan) > 0 {
			jsonErr(w, 400, "Это единственный пользователь папок: "+strings.Join(orphan, ", ")+". Сначала откройте их для всех или добавьте им другого пользователя.")
			return
		}
		if err := a.saveConfig(c); err != nil {
			jsonErr(w, 500, err.Error())
			return
		}
		writeJSON(w, map[string]string{"ok": "Пользователь удалён"})
	})

	mux.HandleFunc("POST /api/cancel", func(w http.ResponseWriter, r *http.Request) {
		id, _ := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
		writeJSON(w, map[string]bool{"ok": a.trk.Cancel(id)})
	})

	mux.HandleFunc("POST /api/block", func(w http.ResponseWriter, r *http.Request) {
		ip := net.ParseIP(r.URL.Query().Get("ip"))
		if ip == nil {
			jsonErr(w, 400, "неверный IP")
			return
		}
		c := a.conf()
		for _, d := range c.DenyNets {
			if d == ip.String() {
				a.trk.CancelIP(ip.String())
				writeJSON(w, map[string]string{"ok": "уже заблокирован"})
				return
			}
		}
		c.DenyNets = append(c.DenyNets, ip.String())
		if err := a.saveConfig(c); err != nil {
			jsonErr(w, 500, err.Error())
			return
		}
		a.trk.CancelIP(ip.String())
		writeJSON(w, map[string]string{"ok": "IP " + ip.String() + " заблокирован"})
	})

	mux.HandleFunc("GET /api/browse", func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Query().Get("path")
		type item struct {
			Name string `json:"name"`
			Path string `json:"path"`
		}
		out := []item{}
		if p == "" {
			for _, d := range listRoots() {
				out = append(out, item{d, d})
			}
			writeJSON(w, map[string]any{"path": "", "parent": "", "dirs": out})
			return
		}
		ents, err := os.ReadDir(p)
		if err != nil {
			if errors.Is(err, os.ErrPermission) {
				jsonErr(w, 403, "Нет доступа к папке")
			} else {
				jsonErr(w, 404, "Папка не найдена")
			}
			return
		}
		for _, e := range ents {
			if e.IsDir() {
				fi, err := e.Info()
				if err == nil && isHiddenFile(fi) {
					continue
				}
				out = append(out, item{e.Name(), filepath.Join(p, e.Name())})
			}
		}
		sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
		parent := filepath.Dir(filepath.Clean(p))
		if parent == filepath.Clean(p) {
			parent = ""
		}
		writeJSON(w, map[string]any{"path": filepath.Clean(p), "parent": parent, "dirs": out})
	})

	return a.adminAuth(securityHeaders(mux))
}

func securityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.Method == http.MethodPost {
			// защита от CSRF: запрос должен идти со страницы самой панели
			if o := r.Header.Get("Origin"); o != "" && !strings.HasSuffix(o, "://"+r.Host) {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			if r.Header.Get("X-Requested-With") != "fsw" {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
		}
		h.ServeHTTP(w, r)
	})
}

func findUserIn(list []User, name string) (User, bool) {
	for _, u := range list {
		if strings.EqualFold(u.Name, name) {
			return u, true
		}
	}
	return User{}, false
}
