package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"html/template"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// User — учётная запись для закрытых папок.
type User struct {
	Name     string `json:"name"`
	PassHash string `json:"pass_hash"`
	Note     string `json:"note,omitempty"`
}

const (
	authCookie = "fsw_auth"
	authTTL    = 30 * 24 * time.Hour
)

type ctxKey int

const userKey ctxKey = 1

func userOf(r *http.Request) string {
	u, _ := r.Context().Value(userKey).(string)
	return u
}

// canAccess: папка без списка пользователей открыта всем.
func canAccess(sh Share, user string) bool {
	if len(sh.Users) == 0 {
		return true
	}
	for _, u := range sh.Users {
		if strings.EqualFold(u, user) {
			return true
		}
	}
	return false
}

func (a *App) findUser(name string) (User, bool) {
	for _, u := range a.conf().Users {
		if strings.EqualFold(u.Name, name) {
			return u, true
		}
	}
	return User{}, false
}

func newSecret() string {
	b := make([]byte, 32)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func (a *App) sign(user string, exp int64, passHash string) string {
	m := hmac.New(sha256.New, []byte(a.conf().Secret))
	m.Write([]byte(strings.ToLower(user) + "|" + strconv.FormatInt(exp, 10) + "|" + passHash))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func (a *App) makeCookie(u User) *http.Cookie {
	exp := time.Now().Add(authTTL).Unix()
	v := base64.RawURLEncoding.EncodeToString([]byte(u.Name)) + "." + strconv.FormatInt(exp, 10) + "." + a.sign(u.Name, exp, u.PassHash)
	return &http.Cookie{Name: authCookie, Value: v, Path: "/", MaxAge: int(authTTL.Seconds()), HttpOnly: true, SameSite: http.SameSiteLaxMode}
}

// currentUser определяет пользователя по cookie или по Basic-аутентификации
// (для менеджеров загрузок, wget, curl, VLC).
func (a *App) currentUser(r *http.Request) string {
	if c, err := r.Cookie(authCookie); err == nil {
		parts := strings.Split(c.Value, ".")
		if len(parts) == 3 {
			nb, err1 := base64.RawURLEncoding.DecodeString(parts[0])
			exp, err2 := strconv.ParseInt(parts[1], 10, 64)
			if err1 == nil && err2 == nil && time.Now().Unix() < exp {
				if u, ok := a.findUser(string(nb)); ok &&
					subtle.ConstantTimeCompare([]byte(a.sign(u.Name, exp, u.PassHash)), []byte(parts[2])) == 1 {
					return u.Name
				}
			}
		}
	}
	if h := r.Header.Get("Authorization"); h != "" {
		if name, ok := a.basicCache.get(h); ok {
			if u, ok := a.findUser(name); ok && a.basicCache.valid(h, u.PassHash) {
				return u.Name
			}
		}
		if name, pass, ok := r.BasicAuth(); ok {
			ip := clientIP(r)
			if a.limiter.blocked(ip) {
				return ""
			}
			if u, ok := a.findUser(name); ok && checkPassword(u.PassHash, pass) {
				a.basicCache.put(h, u.Name, u.PassHash)
				a.limiter.reset(ip)
				return u.Name
			}
			a.limiter.fail(ip)
		}
	}
	return ""
}

// --- кэш проверенных Basic-заголовков (PBKDF2 дорогой, а плеер шлёт много запросов) ---

type basicCache struct {
	mu sync.Mutex
	m  map[string][2]string // заголовок -> {имя, хэш пароля}
}

func (c *basicCache) get(h string) (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.m[h]
	return v[0], ok
}

func (c *basicCache) valid(h, passHash string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.m[h][1] == passHash
}

func (c *basicCache) put(h, name, passHash string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil || len(c.m) > 1000 {
		c.m = map[string][2]string{}
	}
	c.m[h] = [2]string{name, passHash}
}

// --- защита от подбора пароля ---

type loginLimiter struct {
	mu sync.Mutex
	m  map[string]*failRec
}

type failRec struct {
	n     int
	first time.Time
	until time.Time
}

const (
	maxFails    = 8
	failWindow  = 15 * time.Minute
	lockoutTime = 15 * time.Minute
)

func (l *loginLimiter) blocked(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	f := l.m[ip]
	return f != nil && time.Now().Before(f.until)
}

func (l *loginLimiter) fail(ip string) (locked bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.m == nil {
		l.m = map[string]*failRec{}
	}
	now := time.Now()
	f := l.m[ip]
	if f == nil || now.Sub(f.first) > failWindow {
		f = &failRec{first: now}
		l.m[ip] = f
	}
	f.n++
	if f.n >= maxFails {
		f.until = now.Add(lockoutTime)
		f.n = 0
		f.first = now
		return true
	}
	return false
}

func (l *loginLimiter) reset(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.m, ip)
}

// --- страницы входа ---

func safeNext(n string) string {
	if n == "" || !strings.HasPrefix(n, "/") || strings.HasPrefix(n, "//") || strings.HasPrefix(n, "/\\") {
		return "/"
	}
	return n
}

func wantsHTML(r *http.Request) bool {
	return strings.Contains(r.Header.Get("Accept"), "text/html")
}

// denyAccess: анонимного отправляем на вход, вошедшему без прав — 403.
func (a *App) denyAccess(w http.ResponseWriter, r *http.Request, ip string, sh Share, p string) {
	user := userOf(r)
	a.store.Event(Event{T: time.Now(), Type: "denied", IP: ip, Host: a.trk.Host(ip), User: user, Share: sh.Name, Path: p, Status: 403, UA: r.UserAgent()})
	if user == "" {
		if wantsHTML(r) {
			http.Redirect(w, r, "/login?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusSeeOther)
			return
		}
		w.Header().Set("WWW-Authenticate", `Basic realm="FileShare Web", charset="UTF-8"`)
		http.Error(w, "Требуется вход", http.StatusUnauthorized)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusForbidden)
	loginTpl.Execute(w, map[string]any{"Title": a.conf().Title, "Denied": true, "User": user, "Share": sh.Name,
		"Next": r.URL.RequestURI()})
}

func (a *App) serveLogin(w http.ResponseWriter, r *http.Request, ip string) {
	next := safeNext(r.FormValue("next"))
	data := map[string]any{"Title": a.conf().Title, "Next": next, "User": userOf(r)}
	if r.Method == http.MethodPost {
		name := strings.TrimSpace(r.PostFormValue("user"))
		pass := r.PostFormValue("password")
		data["Name"] = name
		switch {
		case a.limiter.blocked(ip):
			data["Error"] = "Слишком много неудачных попыток. Попробуйте через 15 минут."
		default:
			u, ok := a.findUser(name)
			if ok && checkPassword(u.PassHash, pass) {
				a.limiter.reset(ip)
				ck := a.makeCookie(u)
				ck.Secure = isSecureReq(r)
				http.SetCookie(w, ck)
				a.trk.SetUser(ip, u.Name)
				a.store.Event(Event{T: time.Now(), Type: "login", IP: ip, Host: a.trk.Host(ip), User: u.Name, Status: 200, UA: r.UserAgent()})
				http.Redirect(w, r, next, http.StatusSeeOther)
				return
			}
			time.Sleep(700 * time.Millisecond)
			a.store.Event(Event{T: time.Now(), Type: "loginfail", IP: ip, Host: a.trk.Host(ip), User: name, Status: 401, UA: r.UserAgent()})
			if a.limiter.fail(ip) {
				data["Error"] = "Слишком много неудачных попыток. Вход заблокирован на 15 минут."
			} else {
				data["Error"] = "Неверное имя пользователя или пароль"
			}
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusUnauthorized)
		loginTpl.Execute(w, data)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	loginTpl.Execute(w, data)
}

func (a *App) serveLogout(w http.ResponseWriter, r *http.Request, ip string) {
	http.SetCookie(w, &http.Cookie{Name: authCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: isSecureReq(r)})
	a.trk.SetUser(ip, "")
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func withUser(r *http.Request, u string) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), userKey, u))
}

var loginTpl = template.Must(template.New("login").Parse(`<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<link rel="icon" href="/favicon.ico" sizes="any"><link rel="icon" type="image/svg+xml" href="/favicon.svg">
<title>Вход — {{.Title}}</title>
<style>
:root{--bg:#f6f7f9;--card:#fff;--fg:#1d2330;--muted:#6b7280;--line:#e5e7eb;--acc:#2563eb;--bad:#dc2626;--bad-bg:#fdecec}
@media (prefers-color-scheme:dark){:root{--bg:#111418;--card:#1a1f26;--fg:#e6e9ef;--muted:#8b93a1;--line:#2a313b;--acc:#6ea8fe;--bad:#f87171;--bad-bg:#2e1717}}
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:var(--bg);color:var(--fg);font:15px/1.45 "Segoe UI",system-ui,sans-serif;padding:16px}
.card{width:360px;max-width:100%;background:var(--card);border:1px solid var(--line);border-radius:14px;padding:28px}
h1{margin:0 0 4px;font-size:20px;font-weight:600}p{margin:0 0 18px;color:var(--muted);font-size:14px}
label{display:block;font-size:13px;color:var(--muted);margin:12px 0 4px}
input{width:100%;padding:10px 12px;border:1px solid var(--line);border-radius:8px;background:var(--card);color:var(--fg);font:inherit}
input:focus{outline:2px solid color-mix(in srgb,var(--acc) 25%,transparent);border-color:var(--acc)}
button,.btn{display:block;width:100%;margin-top:20px;padding:11px;border:0;border-radius:8px;background:var(--acc);color:#fff;font:inherit;font-weight:600;cursor:pointer;text-align:center;text-decoration:none}
@media (prefers-color-scheme:dark){button,.btn{color:#0b1220}}
.err{background:var(--bad-bg);color:var(--bad);padding:9px 12px;border-radius:8px;font-size:14px;margin-bottom:6px}
.links{margin-top:16px;text-align:center;font-size:14px}.links a{color:var(--acc);text-decoration:none}
.lock{font-size:34px;margin-bottom:8px}
</style></head><body>
<div class="card">
{{if .Denied}}
  <div class="lock">🔒</div><h1>Нет доступа</h1>
  <p>Пользователь <b>{{.User}}</b> не имеет доступа к папке «{{.Share}}».</p>
  <a class="btn" href="/logout">Войти под другим именем</a>
  <div class="links"><a href="/">На главную</a></div>
{{else}}
  <div class="lock">🔒</div><h1>Вход</h1>
  <p>{{.Title}} — доступ к закрытым папкам</p>
  {{if .Error}}<div class="err">{{.Error}}</div>{{end}}
  <form method="post" action="/login">
    <input type="hidden" name="next" value="{{.Next}}">
    <label for="u">Имя пользователя</label><input id="u" name="user" value="{{.Name}}" autocomplete="username" autocapitalize="none" required {{if not .Name}}autofocus{{end}}>
    <label for="p">Пароль</label><input id="p" name="password" type="password" autocomplete="current-password" required {{if .Name}}autofocus{{end}}>
    <button type="submit">Войти</button>
  </form>
  <div class="links"><a href="/">← Открытые папки</a></div>
{{end}}
</div></body></html>`))
