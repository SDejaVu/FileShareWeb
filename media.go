package main

import (
	"bufio"
	_ "embed"
	"encoding/json"
	"html/template"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode"
)

// Форматы, которые браузеры умеют воспроизводить (MKV/MOV — если внутри H.264/AAC).
var mediaTypes = map[string]struct{ Kind, Mime string }{
	".mp4": {"video", "video/mp4"}, ".m4v": {"video", "video/mp4"}, ".webm": {"video", "video/webm"},
	".mkv": {"video", "video/x-matroska"}, ".mov": {"video", "video/quicktime"}, ".ogv": {"video", "video/ogg"},
	".mp3": {"audio", "audio/mpeg"}, ".m4a": {"audio", "audio/mp4"}, ".aac": {"audio", "audio/aac"},
	".ogg": {"audio", "audio/ogg"}, ".oga": {"audio", "audio/ogg"}, ".opus": {"audio", "audio/ogg"},
	".flac": {"audio", "audio/flac"}, ".wav": {"audio", "audio/wav"},
	// воспроизводятся через перекодирование на сервере (FFmpeg)
	".avi": {"video", "video/x-msvideo"}, ".wmv": {"video", "video/x-ms-wmv"}, ".asf": {"video", "video/x-ms-asf"},
	".ts": {"video", "video/mp2t"}, ".mts": {"video", "video/mp2t"}, ".m2ts": {"video", "video/mp2t"},
	".mpg": {"video", "video/mpeg"}, ".mpeg": {"video", "video/mpeg"}, ".vob": {"video", "video/mpeg"},
	".flv": {"video", "video/x-flv"}, ".3gp": {"video", "video/3gpp"}, ".dav": {"video", "application/octet-stream"},
	".h264": {"video", "application/octet-stream"}, ".h265": {"video", "application/octet-stream"}, ".hevc": {"video", "application/octet-stream"},
	".wma": {"audio", "audio/x-ms-wma"}, ".ac3": {"audio", "audio/ac3"}, ".amr": {"audio", "audio/amr"}, ".m4b": {"audio", "audio/mp4"},
}

func mediaKind(name string) string {
	return mediaTypes[strings.ToLower(filepath.Ext(name))].Kind
}

func isSubtitle(name string) bool {
	e := strings.ToLower(filepath.Ext(name))
	return e == ".srt" || e == ".vtt"
}

// naturalLess сравнивает имена «по-человечески»: Серия 2 < Серия 10.
func naturalLess(a, b string) bool {
	ra, rb := []rune(strings.ToLower(a)), []rune(strings.ToLower(b))
	i, j := 0, 0
	for i < len(ra) && j < len(rb) {
		if unicode.IsDigit(ra[i]) && unicode.IsDigit(rb[j]) {
			si := i
			for i < len(ra) && unicode.IsDigit(ra[i]) {
				i++
			}
			sj := j
			for j < len(rb) && unicode.IsDigit(rb[j]) {
				j++
			}
			na := strings.TrimLeft(string(ra[si:i]), "0")
			nb := strings.TrimLeft(string(rb[sj:j]), "0")
			if len(na) != len(nb) {
				return len(na) < len(nb)
			}
			if na != nb {
				return na < nb
			}
			continue
		}
		if ra[i] != rb[j] {
			return ra[i] < rb[j]
		}
		i++
		j++
	}
	return len(ra)-i < len(rb)-j
}

type playItem struct {
	Name string    `json:"name"`
	URL  string    `json:"url"`
	Play string    `json:"play"`
	Kind string    `json:"kind"`
	Size string    `json:"size"`
	Subs []subItem `json:"subs,omitempty"`
}

type subItem struct {
	Label string `json:"label"`
	URL   string `json:"url"`
}

// servePlayer: /play/<папка>/<путь>/<файл> или /play/<папка>/<путь>/ (с первого файла).
func (a *App) servePlayer(w http.ResponseWriter, r *http.Request, ip string) {
	rest := strings.TrimPrefix(r.URL.Path, "/play/")
	name, rel, _ := strings.Cut(rest, "/")
	segs := splitPath(rel)
	sh, ok := a.findShare(name)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if !canAccess(sh, userOf(r)) {
		a.trk.Touch(ip, r.UserAgent(), r.URL.Path, userOf(r))
		a.denyAccess(w, r, ip, sh, "/"+strings.Join(segs, "/"))
		return
	}
	a.trk.Touch(ip, r.UserAgent(), "▶ "+sh.Name+"/"+strings.Join(segs, "/"), userOf(r))
	dirSegs, file := segs, ""
	full, err := safeJoin(sh.Path, strings.Join(segs, "/"))
	var fi os.FileInfo
	if err == nil {
		fi, err = os.Stat(full)
	}
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if !fi.IsDir() {
		dirSegs, file = segs[:len(segs)-1], segs[len(segs)-1]
		full = filepath.Dir(full)
	}
	ents, err := os.ReadDir(full)
	if err != nil {
		http.Error(w, "Не удалось прочитать папку", http.StatusInternalServerError)
		return
	}
	var media []os.FileInfo
	var subs []string
	for _, e := range ents {
		fi, err := e.Info()
		if err != nil || fi.IsDir() || a.hidden(e.Name(), fi) {
			continue
		}
		if e.Type()&os.ModeSymlink != 0 {
			if _, err := safeJoin(sh.Path, strings.Join(append(append([]string{}, dirSegs...), e.Name()), "/")); err != nil {
				continue
			}
		}
		if mediaKind(e.Name()) != "" {
			media = append(media, fi)
		} else if isSubtitle(e.Name()) {
			subs = append(subs, e.Name())
		}
	}
	sort.Slice(media, func(i, j int) bool { return naturalLess(media[i].Name(), media[j].Name()) })
	items := make([]playItem, 0, len(media))
	cur := 0
	for i, m := range media {
		p := append(append([]string{}, dirSegs...), m.Name())
		u := shareURL(sh.Name, p...)
		it := playItem{Name: m.Name(), URL: u, Play: "/play" + strings.TrimPrefix(u, "/s"), Kind: mediaKind(m.Name()), Size: humanSize(m.Size())}
		base := strings.ToLower(strings.TrimSuffix(m.Name(), filepath.Ext(m.Name())))
		for _, s := range subs {
			sb := strings.TrimSuffix(s, filepath.Ext(s))
			if !strings.HasPrefix(strings.ToLower(sb), base) {
				continue
			}
			label := strings.Trim(sb[len(base):], " ._-")
			if label == "" {
				label = "Субтитры"
			}
			sp := append(append([]string{}, dirSegs...), s)
			it.Subs = append(it.Subs, subItem{label, shareURL(sh.Name, sp...) + "?vtt=1"})
		}
		if strings.EqualFold(m.Name(), file) {
			cur = i
		}
		items = append(items, it)
	}
	crumbs := []crumb{{sh.Name, shareURL(sh.Name) + "/"}}
	for i := range dirSegs {
		crumbs = append(crumbs, crumb{dirSegs[i], shareURL(sh.Name, dirSegs[:i+1]...) + "/"})
	}
	_, _, tcOK := a.tc.ready()
	data, _ := json.Marshal(map[string]any{"items": items, "cur": cur, "tc": tcOK && !a.conf().TranscodeOff})
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	playerTpl.Execute(w, map[string]any{
		"Title": a.conf().Title, "Crumbs": crumbs, "Folder": crumbs[len(crumbs)-1].URL,
		"Data": template.JS(data), "Empty": len(items) == 0,
	})
}

var srtTime = regexp.MustCompile(`(\d{1,2}:\d{2}:\d{2}),(\d{3})`)

// serveSubtitles отдаёт .srt/.vtt в формате WebVTT для плеера.
func serveSubtitles(w http.ResponseWriter, full string) {
	f, err := os.Open(full)
	if err != nil {
		http.NotFound(w, nil)
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "text/vtt; charset=utf-8")
	w.Header().Set("Cache-Control", "max-age=300")
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	first := true
	isVTT := strings.EqualFold(filepath.Ext(full), ".vtt")
	for sc.Scan() {
		ln := sc.Text()
		if first {
			ln = strings.TrimPrefix(ln, "\uFEFF")
			first = false
			if !isVTT {
				w.Write([]byte("WEBVTT\n\n"))
			}
		}
		if !isVTT && strings.Contains(ln, "-->") {
			ln = srtTime.ReplaceAllString(ln, "$1.$2")
		}
		w.Write([]byte(ln + "\n"))
	}
}

// writePlay записывает в журнал завершённый просмотр.
func (a *App) writePlay(p *playAgg) {
	pos := int64(0)
	if p.size > 0 && !p.stream {
		pos = p.maxEnd * 100 / p.size
	}
	if p.pct > pos || p.stream {
		pos = p.pct
	}
	if pos > 100 {
		pos = 100
	}
	a.store.Event(Event{
		T: p.last, Type: "play", IP: p.ip, Host: p.host, User: p.user, Share: p.share, Path: p.path,
		Status: 200, Bytes: p.bytes, Size: p.size, DurMs: p.last.Sub(p.start).Milliseconds(),
		Complete: pos >= 97, Pos: pos, UA: p.ua,
	})
}

//go:embed player.html
var playerHTML string

var playerTpl = template.Must(template.New("player").Parse(playerHTML))
