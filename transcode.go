package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---------- поиск FFmpeg и выбор кодировщика ----------

type Transcoder struct {
	mu       sync.RWMutex
	path     string
	version  string
	encoder  string // libx264 | h264_nvenc | h264_qsv | h264_amf
	detected bool
	err      string

	slots   chan struct{}
	probeMu sync.Mutex
	probes  map[string]*Probe
	nProbes int
}

var encoderNames = map[string]string{
	"libx264": "процессор (libx264)", "h264_nvenc": "видеокарта NVIDIA (NVENC)",
	"h264_qsv": "графика Intel (Quick Sync)", "h264_amf": "видеокарта AMD (AMF)",
}

func findFFmpeg(custom string) string {
	if custom != "" {
		if st, err := os.Stat(custom); err == nil && !st.IsDir() {
			return custom
		}
	}
	exe, _ := os.Executable()
	for _, n := range []string{"ffmpeg.exe", "ffmpeg"} {
		p := filepath.Join(filepath.Dir(exe), n)
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	if p, err := exec.LookPath("ffmpeg"); err == nil {
		return p
	}
	return ""
}

func ffCmd(ctx context.Context, path string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, path, args...)
	hideConsole(cmd)
	return cmd
}

// testEncoder пробует закодировать 0.3 с тестового видео.
func testEncoder(path, enc string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	args := []string{"-hide_banner", "-loglevel", "error", "-f", "lavfi", "-i", "testsrc2=s=640x360:r=25:d=0.3"}
	args = append(args, encoderArgs(enc)...)
	args = append(args, "-f", "null", "-")
	return ffCmd(ctx, path, args...).Run() == nil
}

// Detect находит FFmpeg и подходящий кодировщик H.264 (сначала аппаратные).
func (t *Transcoder) Detect(c Config) {
	path := findFFmpeg(c.FFmpegPath)
	t.mu.Lock()
	t.path, t.version, t.encoder, t.err, t.detected = path, "", "", "", false
	n := c.TranscodeMax
	t.slots = make(chan struct{}, n)
	t.mu.Unlock()
	if path == "" {
		t.mu.Lock()
		t.err = "FFmpeg не найден"
		t.detected = true
		t.mu.Unlock()
		logf("FFmpeg не найден — видео в неподдерживаемых браузером форматах воспроизводиться не будет")
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	out, err := ffCmd(ctx, path, "-hide_banner", "-version").Output()
	cancel()
	ver := ""
	if err == nil {
		if m := regexp.MustCompile(`ffmpeg version (\S+)`).FindSubmatch(out); m != nil {
			ver = string(m[1])
		}
	}
	cands := []string{"h264_nvenc", "h264_qsv", "h264_amf", "libx264"}
	if c.TranscodeEncoder != "" && c.TranscodeEncoder != "auto" {
		cands = []string{c.TranscodeEncoder, "libx264"}
	}
	enc := ""
	for _, e := range cands {
		if testEncoder(path, e) {
			enc = e
			break
		}
	}
	t.mu.Lock()
	t.version, t.encoder, t.detected = ver, enc, true
	if enc == "" {
		t.err = "ни один кодировщик H.264 не работает"
	}
	t.mu.Unlock()
	logf("FFmpeg %s: %s, кодировщик %s", ver, path, enc)
}

type TranscodeInfo struct {
	Path     string `json:"path"`
	Version  string `json:"version"`
	Encoder  string `json:"encoder"`
	EncName  string `json:"encoder_name"`
	Detected bool   `json:"detected"`
	Error    string `json:"error"`
	Active   int    `json:"active"`
	Max      int    `json:"max"`
}

func (t *Transcoder) Info() TranscodeInfo {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return TranscodeInfo{t.path, t.version, t.encoder, encoderNames[t.encoder], t.detected, t.err, len(t.slots), cap(t.slots)}
}

func (t *Transcoder) ready() (path, enc string, ok bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.path, t.encoder, t.path != "" && t.encoder != ""
}

// acquire занимает слот перекодирования; освобождать нужно тот же канал
// (при смене настроек канал заменяется новым).
func (t *Transcoder) acquire() (chan struct{}, bool) {
	t.mu.RLock()
	s := t.slots
	t.mu.RUnlock()
	select {
	case s <- struct{}{}:
		return s, true
	default:
		return nil, false
	}
}

func release(s chan struct{}) {
	select {
	case <-s:
	default:
	}
}

// ---------- анализ файла ----------

type Probe struct {
	Container string  `json:"container"`
	VCodec    string  `json:"vcodec"`
	VProfile  string  `json:"vprofile"`
	PixFmt    string  `json:"pixfmt"`
	Width     int     `json:"width"`
	Height    int     `json:"height"`
	ACodec    string  `json:"acodec"`
	Duration  float64 `json:"duration"`
	Mode      string  `json:"mode"` // direct | remux | transcode
	Reason    string  `json:"reason"`
	Error     string  `json:"error,omitempty"`
}

var (
	reDur    = regexp.MustCompile(`Duration: (\d+):(\d{2}):(\d{2}(?:\.\d+)?)`)
	reInput  = regexp.MustCompile(`Input #0, ([^ ]+), from`)
	reVideo  = regexp.MustCompile(`Stream #0:\d+[^:]*: Video: ([a-z0-9_]+)(?: \(([^)]*)\))?[^,]*, ([a-z0-9_]+)`)
	reSize   = regexp.MustCompile(`, (\d{2,5})x(\d{2,5})`)
	reAudio  = regexp.MustCompile(`Stream #0:\d+[^:]*: Audio: ([a-z0-9_]+)`)
	okVideo  = map[string]bool{"h264": true, "vp8": true, "vp9": true, "av1": true}
	okAudio  = map[string]bool{"aac": true, "mp3": true, "opus": true, "vorbis": true, "flac": true}
	mp4Audio = map[string]bool{"aac": true, "mp3": true}
)

func parseProbe(out string) *Probe {
	p := &Probe{}
	if m := reInput.FindStringSubmatch(out); m != nil {
		p.Container = m[1]
	}
	if m := reDur.FindStringSubmatch(out); m != nil {
		h, _ := strconv.Atoi(m[1])
		mi, _ := strconv.Atoi(m[2])
		s, _ := strconv.ParseFloat(m[3], 64)
		p.Duration = float64(h*3600+mi*60) + s
	}
	for _, ln := range strings.Split(out, "\n") {
		if p.VCodec == "" && strings.Contains(ln, "Video:") && !strings.Contains(ln, "(attached pic)") {
			if m := reVideo.FindStringSubmatch(ln); m != nil {
				p.VCodec, p.VProfile, p.PixFmt = m[1], m[2], m[3]
				if s := reSize.FindStringSubmatch(ln); s != nil {
					p.Width, _ = strconv.Atoi(s[1])
					p.Height, _ = strconv.Atoi(s[2])
				}
			}
		}
		if p.ACodec == "" && strings.Contains(ln, "Audio:") {
			if m := reAudio.FindStringSubmatch(ln); m != nil {
				p.ACodec = m[1]
			}
		}
	}
	p.decide()
	return p
}

func (p *Probe) decide() {
	isMP4 := strings.Contains(p.Container, "mp4") || strings.Contains(p.Container, "mov")
	isWebM := strings.Contains(p.Container, "webm") || strings.Contains(p.Container, "matroska")
	audioOK := p.ACodec == "" || okAudio[p.ACodec]
	videoOK := p.VCodec == "" || (okVideo[p.VCodec] && !strings.Contains(p.PixFmt, "10") && !strings.Contains(p.PixFmt, "422") && !strings.Contains(p.PixFmt, "444"))
	switch {
	case p.VCodec == "" && p.ACodec == "":
		p.Mode, p.Reason = "direct", "не удалось определить формат"
	case videoOK && audioOK && (isMP4 || (isWebM && p.VCodec != "h264") || p.VCodec == ""):
		p.Mode = "direct"
	case videoOK && p.VCodec != "":
		p.Mode = "remux"
		if !audioOK {
			p.Reason = "звук " + strings.ToUpper(p.ACodec) + " не поддерживается браузером"
		} else {
			p.Reason = "контейнер " + p.Container + " не поддерживается браузером"
		}
	case p.VCodec == "" && !audioOK:
		p.Mode, p.Reason = "transcode", "аудио "+strings.ToUpper(p.ACodec)+" не поддерживается браузером"
	default:
		p.Mode = "transcode"
		v := strings.ToUpper(p.VCodec)
		if p.VCodec == "hevc" {
			v = "H.265/HEVC"
		}
		p.Reason = "видео " + v + " не поддерживается браузером"
		if okVideo[p.VCodec] {
			p.Reason = "видео " + v + " " + p.PixFmt + " (10 бит / 4:2:2) не поддерживается браузером"
		}
	}
}

func (t *Transcoder) Probe(full string, fi os.FileInfo) *Probe {
	path, _, _ := t.ready()
	if path == "" {
		return &Probe{Mode: "direct", Error: "FFmpeg не найден"}
	}
	key := fmt.Sprintf("%s|%d|%d", full, fi.Size(), fi.ModTime().UnixNano())
	t.probeMu.Lock()
	if p, ok := t.probes[key]; ok {
		t.probeMu.Unlock()
		return p
	}
	t.probeMu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := ffCmd(ctx, path, "-hide_banner", "-nostdin", "-i", full)
	out, _ := cmd.CombinedOutput() // ffmpeg без выходного файла всегда завершается с ошибкой
	p := parseProbe(string(out))
	t.probeMu.Lock()
	if t.probes == nil || len(t.probes) > 5000 {
		t.probes = map[string]*Probe{}
	}
	t.probes[key] = p
	t.probeMu.Unlock()
	return p
}

// ---------- перекодирование ----------

func encoderArgs(enc string) []string {
	switch enc {
	case "h264_nvenc":
		return []string{"-c:v", "h264_nvenc", "-preset", "p4", "-rc", "vbr", "-cq", "24", "-b:v", "0", "-pix_fmt", "yuv420p"}
	case "h264_qsv":
		return []string{"-c:v", "h264_qsv", "-preset", "veryfast", "-global_quality", "24", "-pix_fmt", "nv12"}
	case "h264_amf":
		return []string{"-c:v", "h264_amf", "-quality", "speed", "-rc", "cqp", "-qp_i", "23", "-qp_p", "25", "-pix_fmt", "nv12"}
	default:
		return []string{"-c:v", "libx264", "-preset", "veryfast", "-crf", "23", "-pix_fmt", "yuv420p"}
	}
}

func buildArgs(file string, start float64, mode, enc string, maxH int, hw bool, p *Probe) []string {
	args := []string{"-hide_banner", "-loglevel", "error", "-nostdin"}
	if mode == "transcode" && hw {
		args = append(args, "-hwaccel", "auto")
	}
	if start > 0.5 {
		args = append(args, "-ss", strconv.FormatFloat(start, 'f', 2, 64))
	}
	args = append(args, "-i", file, "-map", "0:v:0?", "-map", "0:a:0?", "-sn", "-dn", "-map_metadata", "-1")
	if p.VCodec == "" {
		// только звук
		args = append(args, "-vn", "-c:a", "aac", "-b:a", "192k", "-ac", "2")
	} else {
		if mode == "transcode" {
			if maxH > 0 && p.Height > maxH {
				args = append(args, "-vf", fmt.Sprintf("scale=-2:%d", maxH))
			}
			args = append(args, encoderArgs(enc)...)
			args = append(args, "-force_key_frames", "expr:gte(t,n_forced*2)")
		} else {
			args = append(args, "-c:v", "copy")
		}
		if p.ACodec == "" || mp4Audio[p.ACodec] {
			args = append(args, "-c:a", "copy")
		} else {
			args = append(args, "-c:a", "aac", "-b:a", "128k", "-ac", "2")
		}
	}
	return append(args, "-avoid_negative_ts", "make_zero",
		"-movflags", "frag_keyframe+empty_moov+default_base_moof", "-frag_duration", "2000000",
		"-f", "mp4", "pipe:1")
}

// serveStream отдаёт файл, перекодированный «на лету» в фрагментированный MP4.
// ?tc=1 — режим по анализу (remux/transcode), ?tc=2 — принудительно перекодировать, ?t= — с какой секунды.
func (a *App) serveStream(w http.ResponseWriter, r *http.Request, ip string, sh Share, clean, full string, fi os.FileInfo) {
	c := a.conf()
	path, enc, ok := a.tc.ready()
	if !ok || c.TranscodeOff {
		http.Error(w, "Перекодирование недоступно", http.StatusServiceUnavailable)
		return
	}
	q := r.URL.Query()
	p := a.tc.Probe(full, fi)
	mode := p.Mode
	if mode == "direct" {
		mode = "remux"
	}
	if q.Get("tc") == "2" {
		mode = "transcode"
	}
	start, _ := strconv.ParseFloat(q.Get("t"), 64)
	if start < 0 || (p.Duration > 0 && start > p.Duration) {
		start = 0
	}
	if mode == "transcode" {
		slot, ok := a.tc.acquire()
		if !ok {
			http.Error(w, "Сервер занят: достигнут предел одновременных перекодирований", http.StatusServiceUnavailable)
			return
		}
		defer release(slot)
	}
	maxH := c.TranscodeMaxHeight
	if maxH >= 100000 {
		maxH = 0
	}

	tr := a.trk.Begin(ip, sh.Name, clean, r.UserAgent(), fi.Size(), false, true)
	a.trk.mu.Lock()
	tr.Mode = mode
	tr.StartSec = start
	if p.Duration > 0 {
		tr.Offset = int64(start / p.Duration * float64(fi.Size()))
	}
	a.trk.mu.Unlock()
	defer a.trk.End(tr)

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	run := func(hw bool) (started bool, err error) {
		cmd := ffCmd(ctx, path, buildArgs(full, start, mode, enc, maxH, hw, p)...)
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			return false, err
		}
		var stderr strings.Builder
		cmd.Stderr = &limitWriter{w: &stderr, n: 4096}
		if err := cmd.Start(); err != nil {
			return false, err
		}
		defer cmd.Wait()
		buf := make([]byte, 64*1024)
		n, rerr := io.ReadFull(stdout, buf[:8*1024])
		if n == 0 {
			cmd.Wait()
			return false, fmt.Errorf("ffmpeg: %s", strings.TrimSpace(stderr.String()))
		}
		w.Header().Set("Content-Type", "video/mp4")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Accept-Ranges", "none")
		w.Header().Set("X-Content-Duration", strconv.FormatFloat(p.Duration, 'f', 2, 64))
		cw := &countWriter{ResponseWriter: w, tr: tr}
		cw.WriteHeader(http.StatusOK)
		if _, err := cw.Write(buf[:n]); err != nil {
			cancel()
			return true, nil
		}
		if rerr == nil {
			if _, err := io.CopyBuffer(cw, stdout, buf); err != nil {
				cancel() // клиент ушёл или администратор прервал передачу
			}
		}
		return true, nil
	}

	started, err := run(true)
	if !started && mode == "transcode" && ctx.Err() == nil {
		logf("перекодирование с аппаратным декодированием не удалось (%v), повтор без него", err)
		started, err = run(false)
	}
	if !started {
		if ctx.Err() == nil {
			logf("перекодирование %s: %v", full, err)
			http.Error(w, "Не удалось перекодировать файл", http.StatusInternalServerError)
		}
	}
}

type limitWriter struct {
	w io.Writer
	n int
}

func (l *limitWriter) Write(p []byte) (int, error) {
	if l.n > 0 {
		k := len(p)
		if k > l.n {
			k = l.n
		}
		l.w.Write(p[:k])
		l.n -= k
	}
	return len(p), nil
}

func (a *App) serveProbe(w http.ResponseWriter, full string, fi os.FileInfo) {
	info := a.tc.Info()
	c := a.conf()
	var p *Probe
	if info.Path != "" && info.Encoder != "" && !c.TranscodeOff {
		p = a.tc.Probe(full, fi)
	} else {
		p = &Probe{Mode: "direct", Error: "перекодирование недоступно"}
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(map[string]any{"probe": p, "transcode": info.Encoder != "" && !c.TranscodeOff, "encoder": info.Encoder})
}
