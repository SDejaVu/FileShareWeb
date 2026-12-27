package main

import (
	"errors"
	"fmt"
	"html/template"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

var errCanceled = errors.New("передача прервана администратором")

func clientIP(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

func (a *App) publicHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.fromProxy(r)
		ipStr := clientIP(r)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if !a.ipAllowed(net.ParseIP(ipStr)) {
			a.store.Event(Event{T: time.Now(), Type: "denied", IP: ipStr, Host: a.trk.Host(ipStr), User: userOf(r), Path: r.URL.Path, Status: 403, UA: r.UserAgent()})
			http.Error(w, "Доступ запрещён", http.StatusForbidden)
			return
		}
		r = withUser(r, a.currentUser(r))
		switch r.URL.Path {
		case "/login":
			a.trk.Touch(ipStr, r.UserAgent(), "", userOf(r))
			a.serveLogin(w, r, ipStr)
			return
		case "/logout":
			a.serveLogout(w, r, ipStr)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "Только чтение", http.StatusMethodNotAllowed)
			return
		}
		switch {
		case r.URL.Path == "/":
			a.trk.Touch(ipStr, r.UserAgent(), "/", userOf(r))
			a.serveRoot(w, r)
		case strings.HasPrefix(r.URL.Path, "/s/"):
			a.serveShare(w, r, ipStr)
		case strings.HasPrefix(r.URL.Path, "/play/"):
			a.servePlayer(w, r, ipStr)
		case r.URL.Path == "/favicon.ico", r.URL.Path == "/favicon.svg":
			serveFavicon(w, r)
		default:
			http.NotFound(w, r)
		}
	})
}

func (a *App) findShare(name string) (Share, bool) {
	for _, s := range a.conf().Shares {
		if strings.EqualFold(s.Name, name) {
			return s, true
		}
	}
	return Share{}, false
}

func within(root, p string) bool {
	rel, err := filepath.Rel(root, p)
	if err != nil || filepath.IsAbs(rel) {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// safeJoin строит путь внутри корня папки и не даёт выйти за её пределы
// (.., символические ссылки и junction, потоки NTFS "file:stream").
func safeJoin(root, rel string) (string, error) {
	if strings.ContainsAny(rel, "\\:\x00") {
		return "", os.ErrPermission
	}
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	full := filepath.Join(rootAbs, filepath.FromSlash(path.Clean("/"+rel)))
	if !within(rootAbs, full) {
		return "", os.ErrPermission
	}
	rr, err := filepath.EvalSymlinks(rootAbs)
	if err != nil {
		return "", err
	}
	rf, err := filepath.EvalSymlinks(full)
	if err != nil {
		return "", err
	}
	if !within(rr, rf) {
		return "", os.ErrPermission
	}
	return full, nil
}

var hiddenNames = map[string]bool{"desktop.ini": true, "thumbs.db": true, "$recycle.bin": true, "system volume information": true}

func (a *App) hidden(name string, fi os.FileInfo) bool {
	if a.conf().ShowHidden {
		return false
	}
	l := strings.ToLower(name)
	return hiddenNames[l] || strings.HasPrefix(name, "~$") || isHiddenFile(fi)
}

func shareURL(share string, segs ...string) string {
	u := "/s/" + url.PathEscape(share)
	for _, s := range segs {
		u += "/" + url.PathEscape(s)
	}
	return u
}

func splitPath(p string) []string {
	var out []string
	for _, s := range strings.Split(p, "/") {
		if s != "" && s != "." {
			out = append(out, s)
		}
	}
	return out
}

func (a *App) serveShare(w http.ResponseWriter, r *http.Request, ip string) {
	rest := strings.TrimPrefix(r.URL.Path, "/s/")
	name, rel, _ := strings.Cut(rest, "/")
	segs := splitPath(rel)
	clean := "/" + strings.Join(segs, "/")
	sh, ok := a.findShare(name)
	if !ok {
		a.trk.Touch(ip, r.UserAgent(), r.URL.Path, userOf(r))
		a.store.Event(Event{T: time.Now(), Type: "notfound", IP: ip, Host: a.trk.Host(ip), User: userOf(r), Share: name, Path: clean, Status: 404, UA: r.UserAgent()})
		http.NotFound(w, r)
		return
	}
	if !canAccess(sh, userOf(r)) {
		a.trk.Touch(ip, r.UserAgent(), r.URL.Path, userOf(r))
		a.denyAccess(w, r, ip, sh, clean)
		return
	}
	a.trk.Touch(ip, r.UserAgent(), sh.Name+clean, userOf(r))
	full, err := safeJoin(sh.Path, rel)
	var fi os.FileInfo
	if err == nil {
		fi, err = os.Stat(full)
	}
	if err == nil && len(segs) > 0 && a.hidden(segs[len(segs)-1], fi) {
		err = os.ErrNotExist
	}
	if err != nil {
		code := http.StatusNotFound
		if errors.Is(err, os.ErrPermission) {
			code = http.StatusForbidden
		}
		a.store.Event(Event{T: time.Now(), Type: "notfound", IP: ip, Host: a.trk.Host(ip), User: userOf(r), Share: sh.Name, Path: clean, Status: code, UA: r.UserAgent()})
		http.Error(w, http.StatusText(code), code)
		return
	}
	if fi.IsDir() {
		if !strings.HasSuffix(r.URL.Path, "/") {
			http.Redirect(w, r, shareURL(sh.Name, segs...)+"/", http.StatusMovedPermanently)
			return
		}
		a.serveDir(w, r, ip, sh, segs, full)
		return
	}
	a.serveFile(w, r, ip, sh, clean, full, fi)
}

type countWriter struct {
	http.ResponseWriter
	tr     *Transfer
	status int
}

func (c *countWriter) WriteHeader(code int) {
	c.status = code
	if n, err := strconv.ParseInt(c.Header().Get("Content-Length"), 10, 64); err == nil {
		c.tr.Expected = n
	}
	// Content-Range: bytes 1000-1999/5000 — откуда начинается отдача
	if cr := c.Header().Get("Content-Range"); strings.HasPrefix(cr, "bytes ") {
		if a, _, ok := strings.Cut(strings.TrimPrefix(cr, "bytes "), "-"); ok {
			c.tr.Offset, _ = strconv.ParseInt(a, 10, 64)
		}
	}
	c.ResponseWriter.WriteHeader(code)
}

func (c *countWriter) Write(p []byte) (int, error) {
	if c.tr.canceled.Load() {
		return 0, errCanceled
	}
	if c.status == 0 {
		c.WriteHeader(http.StatusOK)
	}
	n, err := c.ResponseWriter.Write(p)
	c.tr.Sent.Add(int64(n))
	return n, err
}

var inlineExt = map[string]bool{".pdf": true, ".txt": true, ".log": true, ".jpg": true, ".jpeg": true, ".png": true, ".gif": true, ".webp": true, ".svg": false, ".mp4": true, ".webm": true, ".mp3": true, ".ogg": true, ".wav": true}

func contentDisposition(kind, name string) string {
	ascii := strings.Map(func(r rune) rune {
		if r < 32 || r > 126 || r == '"' || r == '\\' {
			return '_'
		}
		return r
	}, name)
	return fmt.Sprintf(`%s; filename="%s"; filename*=UTF-8''%s`, kind, ascii, url.PathEscape(name))
}

func (a *App) serveFile(w http.ResponseWriter, r *http.Request, ip string, sh Share, clean, full string, fi os.FileInfo) {
	f, err := os.Open(full)
	if err != nil {
		http.Error(w, "Не удалось открыть файл", http.StatusInternalServerError)
		return
	}
	defer f.Close()
	ext := strings.ToLower(filepath.Ext(fi.Name()))
	q := r.URL.Query()
	if q.Get("vtt") == "1" && isSubtitle(fi.Name()) {
		serveSubtitles(w, full)
		return
	}
	if mediaKind(fi.Name()) != "" {
		switch {
		case q.Get("probe") == "1":
			a.serveProbe(w, full, fi)
			return
		case q.Get("progress") != "":
			pct, _ := strconv.ParseInt(q.Get("progress"), 10, 64)
			a.trk.PlayProgress(ip, sh.Name, clean, r.UserAgent(), fi.Size(), pct)
			w.WriteHeader(http.StatusNoContent)
			return
		case q.Get("tc") != "" && r.Method == http.MethodGet:
			a.serveStream(w, r, ip, sh, clean, full, fi)
			return
		}
	}
	play := q.Get("play") == "1" && mediaKind(fi.Name()) != ""
	if play || (q.Get("view") == "1" && (inlineExt[ext] || mediaKind(fi.Name()) != "")) {
		w.Header().Set("Content-Disposition", contentDisposition("inline", fi.Name()))
	} else {
		w.Header().Set("Content-Disposition", contentDisposition("attachment", fi.Name()))
	}
	if mt, ok := mediaTypes[ext]; ok {
		w.Header().Set("Content-Type", mt.Mime)
	} else if ct := mime.TypeByExtension(ext); ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	if r.Method == http.MethodHead {
		http.ServeContent(w, r, fi.Name(), fi.ModTime(), f)
		return
	}
	ranged := r.Header.Get("Range") != ""
	tr := a.trk.Begin(ip, sh.Name, clean, r.UserAgent(), fi.Size(), ranged, play)
	cw := &countWriter{ResponseWriter: w, tr: tr}
	http.ServeContent(cw, r, fi.Name(), fi.ModTime(), f)
	a.trk.End(tr)
	if play {
		return // плеер шлёт много Range-запросов; в журнал попадёт один итоговый «просмотр»
	}
	sent := tr.Sent.Load()
	status := cw.status
	if status == 0 {
		status = 200
	}
	if status == http.StatusNotModified || status == http.StatusRequestedRangeNotSatisfiable {
		return
	}
	a.store.Event(Event{
		T: time.Now(), Type: "download", IP: ip, Host: a.trk.Host(ip), User: userOf(r), Share: sh.Name, Path: clean,
		Status: status, Bytes: sent, Size: fi.Size(), DurMs: time.Since(tr.Start).Milliseconds(),
		Complete: sent >= tr.Expected, Ranged: status == http.StatusPartialContent,
		Canceled: tr.canceled.Load(), UA: r.UserAgent(),
	})
}

// ----- страницы -----

type crumb struct{ Name, URL string }
type shareCard struct {
	Name, URL      string
	Locked, Closed bool
}
type entry struct {
	Name, URL, ViewURL, Size, Mod string
	PlayURL, Kind                 string
	IsDir                         bool
	SortSize                      int64
	SortMod                       int64
}

func humanSize(n int64) string {
	units := []string{"Б", "КБ", "МБ", "ГБ", "ТБ"}
	f := float64(n)
	i := 0
	for f >= 1024 && i < len(units)-1 {
		f /= 1024
		i++
	}
	if i == 0 {
		return fmt.Sprintf("%d %s", n, units[0])
	}
	return fmt.Sprintf("%.1f %s", f, units[i])
}

func (a *App) serveRoot(w http.ResponseWriter, r *http.Request) {
	c := a.conf()
	user := userOf(r)
	var shares []shareCard
	anyLocked := false
	for _, s := range c.Shares {
		locked := !canAccess(s, user)
		if locked {
			anyLocked = true
			if c.HideLocked && user == "" {
				continue
			}
		}
		shares = append(shares, shareCard{s.Name, shareURL(s.Name) + "/", locked, len(s.Users) > 0})
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	pageTpl.Execute(w, map[string]any{"Title": c.Title, "Root": true, "Shares": shares, "User": user,
		"HasUsers": len(c.Users) > 0, "AnyLocked": anyLocked})
}

func (a *App) serveDir(w http.ResponseWriter, r *http.Request, ip string, sh Share, segs []string, full string) {
	ents, err := os.ReadDir(full)
	if err != nil {
		http.Error(w, "Не удалось прочитать папку", http.StatusInternalServerError)
		return
	}
	a.store.Event(Event{T: time.Now(), Type: "browse", IP: ip, Host: a.trk.Host(ip), User: userOf(r), Share: sh.Name, Path: "/" + strings.Join(segs, "/"), Status: 200, UA: r.UserAgent()})
	var list []entry
	var total int64
	nd, nf, nm := 0, 0, 0
	for _, e := range ents {
		fi, err := e.Info()
		if err != nil || a.hidden(e.Name(), fi) {
			continue
		}
		p := append(append([]string{}, segs...), e.Name())
		if e.Type()&os.ModeSymlink != 0 {
			// ссылки, ведущие за пределы общей папки, не показываем
			if _, err := safeJoin(sh.Path, strings.Join(p, "/")); err != nil {
				continue
			}
		}
		en := entry{Name: e.Name(), IsDir: fi.IsDir(), Mod: fi.ModTime().Format("02.01.2006 15:04"), SortMod: fi.ModTime().Unix()}
		if en.IsDir {
			en.URL = shareURL(sh.Name, p...) + "/"
			nd++
		} else {
			en.URL = shareURL(sh.Name, p...)
			en.Size = humanSize(fi.Size())
			en.SortSize = fi.Size()
			if k := mediaKind(e.Name()); k != "" {
				en.Kind = k
				en.PlayURL = "/play" + strings.TrimPrefix(en.URL, "/s")
				nm++
			} else if inlineExt[strings.ToLower(filepath.Ext(e.Name()))] {
				en.ViewURL = en.URL + "?view=1"
			}
			total += fi.Size()
			nf++
		}
		list = append(list, en)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].IsDir != list[j].IsDir {
			return list[i].IsDir
		}
		return naturalLess(list[i].Name, list[j].Name)
	})
	crumbs := []crumb{{sh.Name, shareURL(sh.Name) + "/"}}
	for i := range segs {
		crumbs = append(crumbs, crumb{segs[i], shareURL(sh.Name, segs[:i+1]...) + "/"})
	}
	parent := "/"
	if len(segs) > 0 {
		parent = shareURL(sh.Name, segs[:len(segs)-1]...) + "/"
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	err = pageTpl.Execute(w, map[string]any{
		"Title": a.conf().Title, "Crumbs": crumbs, "Entries": list, "Parent": parent, "User": userOf(r), "HasUsers": len(a.conf().Users) > 0,
		"PlayAll": map[bool]string{true: "/play" + strings.TrimPrefix(shareURL(sh.Name, segs...), "/s") + "/", false: ""}[nm > 0], "MediaCount": nm,
		"Summary": fmt.Sprintf("Папок: %d, файлов: %d, %s", nd, nf, humanSize(total)),
	})
	if err != nil && err != io.ErrClosedPipe {
		logf("шаблон: %v", err)
	}
}

var pageTpl = template.Must(template.New("p").Parse(`<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<link rel="icon" href="/favicon.ico" sizes="any"><link rel="icon" type="image/svg+xml" href="/favicon.svg">
<title>{{.Title}}</title>
<style>
:root{--bg:#f6f7f9;--card:#fff;--fg:#1d2330;--muted:#6b7280;--line:#e5e7eb;--acc:#2563eb;--hov:#f1f5ff}
@media (prefers-color-scheme:dark){:root{--bg:#111418;--card:#1a1f26;--fg:#e6e9ef;--muted:#8b93a1;--line:#2a313b;--acc:#6ea8fe;--hov:#1f2733}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.45 "Segoe UI",system-ui,sans-serif}
header{padding:18px 20px;border-bottom:1px solid var(--line);background:var(--card)}
header{display:flex;align-items:center;justify-content:space-between;gap:12px}header h1{margin:0;font-size:19px;font-weight:600}
.acct{font-size:14px;color:var(--muted);white-space:nowrap}.acct a{color:var(--acc);text-decoration:none}
.card.locked{opacity:.75}.card .lk{margin-left:auto;font-size:15px}header h1 a{color:inherit;text-decoration:none}
main{max-width:1100px;margin:0 auto;padding:18px 16px}
.crumbs{display:flex;flex-wrap:wrap;gap:4px;align-items:center;margin-bottom:12px;font-size:15px}
.crumbs a{color:var(--acc);text-decoration:none}.crumbs span{color:var(--muted)}
.bar{display:flex;gap:10px;align-items:center;justify-content:space-between;margin-bottom:10px;flex-wrap:wrap}
.bar input{flex:1;min-width:200px;max-width:360px;padding:8px 10px;border:1px solid var(--line);border-radius:8px;background:var(--card);color:var(--fg);font:inherit}
.muted{color:var(--muted);font-size:13px}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:10px;overflow:hidden}
th,td{padding:9px 12px;text-align:left;border-bottom:1px solid var(--line)}th{font-size:12px;font-weight:600;color:var(--muted);text-transform:uppercase;letter-spacing:.04em;cursor:pointer;user-select:none}
tr:last-child td{border-bottom:0}tbody tr:hover{background:var(--hov)}
td a{color:var(--fg);text-decoration:none;word-break:break-word}td a:hover{color:var(--acc)}
.ic{width:22px;display:inline-block;color:var(--muted)}.num{text-align:right;white-space:nowrap}.mod{white-space:nowrap;color:var(--muted)}
.view{margin-left:8px;font-size:12px;color:var(--acc)!important;white-space:nowrap}
.playall{padding:8px 14px;border-radius:8px;background:var(--acc);color:#fff;text-decoration:none;font-weight:500;white-space:nowrap}
@media (prefers-color-scheme:dark){.playall{color:#0b1220}}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(220px,1fr));gap:12px}
.card{display:flex;gap:12px;align-items:center;padding:16px;background:var(--card);border:1px solid var(--line);border-radius:12px;color:var(--fg);text-decoration:none;font-weight:500}
.card:hover{border-color:var(--acc)}.card svg{flex:none;color:var(--acc)}
@media (max-width:640px){.mod{display:none}}
</style></head><body>
<header><h1><a href="/">{{.Title}}</a></h1><div class="acct">{{if .User}}👤 {{.User}} · <a href="/logout">Выйти</a>{{else if .HasUsers}}<a href="/login">Войти</a>{{end}}</div></header>
<main>
{{if .Root}}
  {{if .Shares}}<div class="grid">{{range .Shares}}<a class="card{{if .Locked}} locked{{end}}" href="{{.URL}}"{{if .Locked}} title="Требуется вход"{{end}}><svg width="26" height="26" viewBox="0 0 24 24" fill="currentColor"><path d="M10 4l2 2h8a2 2 0 012 2v10a2 2 0 01-2 2H4a2 2 0 01-2-2V6a2 2 0 012-2h6z"/></svg>{{.Name}}{{if .Locked}}<span class="lk">🔒</span>{{else if .Closed}}<span class="lk" title="Закрытая папка, у вас есть доступ">🔓</span>{{end}}</a>{{end}}</div>
  {{else}}<p class="muted">Нет общих папок.</p>{{end}}
{{else}}
  <div class="crumbs"><a href="/">Главная</a>{{range .Crumbs}}<span>/</span><a href="{{.URL}}">{{.Name}}</a>{{end}}</div>
  <div class="bar"><input id="q" type="search" placeholder="Фильтр по имени…" autocomplete="off">{{if .PlayAll}}<a class="playall" href="{{.PlayAll}}">▶ Воспроизвести всё ({{.MediaCount}})</a>{{end}}<span class="muted">{{.Summary}}</span></div>
  <table id="t"><thead><tr><th data-k="n">Имя</th><th data-k="s" class="num">Размер</th><th data-k="m" class="mod">Изменён</th></tr></thead><tbody>
  <tr><td><a href="{{.Parent}}"><span class="ic">↰</span>..</a></td><td></td><td class="mod"></td></tr>
  {{range .Entries}}<tr data-n="{{.Name}}" data-s="{{.SortSize}}" data-m="{{.SortMod}}" data-d="{{if .IsDir}}1{{else}}0{{end}}">
  <td>{{if .IsDir}}<a href="{{.URL}}"><span class="ic">📁</span>{{.Name}}</a>{{else}}<a href="{{.URL}}" download><span class="ic">{{if eq .Kind "video"}}🎬{{else if eq .Kind "audio"}}🎵{{else}}📄{{end}}</span>{{.Name}}</a>{{if .PlayURL}}<a class="view play" href="{{.PlayURL}}">▶ {{if eq .Kind "audio"}}слушать{{else}}смотреть{{end}}</a>{{else if .ViewURL}}<a class="view" href="{{.ViewURL}}" target="_blank" rel="noopener">открыть</a>{{end}}{{end}}</td>
  <td class="num">{{.Size}}</td><td class="mod">{{.Mod}}</td></tr>{{end}}
  </tbody></table>
<script>
const q=document.getElementById('q'),tb=document.querySelector('#t tbody');
q.addEventListener('input',()=>{const v=q.value.toLowerCase();tb.querySelectorAll('tr[data-n]').forEach(r=>r.style.display=r.dataset.n.toLowerCase().includes(v)?'':'none')});
let dir={};document.querySelectorAll('th[data-k]').forEach(th=>th.onclick=()=>{const k=th.dataset.k;dir[k]=-(dir[k]||-1);
const rows=[...tb.querySelectorAll('tr[data-n]')];rows.sort((a,b)=>{if(a.dataset.d!==b.dataset.d)return b.dataset.d-a.dataset.d;
const x=a.dataset[k],y=b.dataset[k];return (k==='n'?x.localeCompare(y,'ru',{numeric:true}):(x-y))*dir[k]});rows.forEach(r=>tb.appendChild(r))});
</script>
{{end}}
</main></body></html>`))
