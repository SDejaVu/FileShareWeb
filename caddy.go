package main

// Встроенный HTTPS: FileShare Web запускает caddy.exe дочерним процессом.
// Caddy принимает HTTPS (и HTTP для проверки Let's Encrypt и редиректа),
// сам получает и продлевает сертификат и передаёт запросы на порт раздачи.

import (
	"bufio"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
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

var domainRe = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$`)
var emailRe = regexp.MustCompile(`^[^@\s"]+@[^@\s"]+\.[^@\s"]+$`)

func caddyDir() string { return filepath.Join(dataDir(), "caddy") }

func caddyLogPath() string { return filepath.Join(caddyDir(), "caddy.log") }

// caddyExe ищет caddy.exe рядом с программой.
func caddyExe() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	for _, n := range []string{"caddy.exe", "caddy"} {
		p := filepath.Join(filepath.Dir(exe), n)
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	return ""
}

// validateHTTPS проверяет настройки HTTPS относительно остальных портов.
func validateHTTPS(h HTTPSConfig, c Config) error {
	if !h.Enabled {
		return nil
	}
	if !domainRe.MatchString(h.Domain) {
		return fmt.Errorf("укажите доменное имя, например files.example.ru (IP-адрес не подходит: Let's Encrypt выдаёт сертификаты на домены)")
	}
	if h.Email != "" && !emailRe.MatchString(h.Email) {
		return fmt.Errorf("неверный e-mail: %s", h.Email)
	}
	for _, p := range []int{h.HTTPPort, h.HTTPSPort} {
		if p < 1 || p > 65535 {
			return fmt.Errorf("порт должен быть от 1 до 65535")
		}
	}
	if h.HTTPPort == h.HTTPSPort {
		return fmt.Errorf("порты HTTP и HTTPS должны различаться")
	}
	for _, p := range []int{h.HTTPPort, h.HTTPSPort} {
		ps := strconv.Itoa(p)
		if ps == portOf(c.PublicAddr) {
			return fmt.Errorf("порт %d уже занят раздачей файлов — для HTTPS нужен другой порт (обычно раздача на 8080, HTTPS на 443)", p)
		}
		if ps == portOf(c.AdminAddr) {
			return fmt.Errorf("порт %d уже занят панелью управления", p)
		}
	}
	return nil
}

// proxyKey — секрет, по которому раздача узнаёт запросы от своего Caddy.
func proxyKey(c Config) string {
	s := sha256.Sum256([]byte("fsw-caddy|" + c.Secret))
	return hex.EncodeToString(s[:16])
}

func upstreamAddr(c Config) string {
	h, p, _ := net.SplitHostPort(c.PublicAddr)
	switch h {
	case "", "0.0.0.0":
		h = "127.0.0.1"
	case "::":
		h = "::1"
	}
	return net.JoinHostPort(h, p)
}

func caddyQuote(s string) string {
	return `"` + strings.ReplaceAll(filepath.ToSlash(s), `"`, ``) + `"`
}

func buildCaddyfile(c Config) string {
	h := c.HTTPS
	var b strings.Builder
	b.WriteString("# Создано FileShare Web автоматически — изменения будут перезаписаны.\n")
	b.WriteString("# Настройки HTTPS меняются в панели управления: «Настройки» → «HTTPS».\n{\n")
	b.WriteString("\tadmin off\n")
	if h.Email != "" {
		fmt.Fprintf(&b, "\temail %s\n", h.Email)
	}
	fmt.Fprintf(&b, "\thttp_port %d\n\thttps_port %d\n", h.HTTPPort, h.HTTPSPort)
	fmt.Fprintf(&b, "\tstorage file_system {\n\t\troot %s\n\t}\n", caddyQuote(filepath.Join(caddyDir(), "data")))
	b.WriteString("\tgrace_period 5s\n}\n\n")
	site := h.Domain
	if h.HTTPSPort != 443 {
		site = fmt.Sprintf("%s:%d", h.Domain, h.HTTPSPort)
	}
	fmt.Fprintf(&b, "%s {\n", site)
	fmt.Fprintf(&b, "\treverse_proxy %s {\n", upstreamAddr(c))
	b.WriteString("\t\theader_up X-Fsw-Client {remote_host}\n")
	b.WriteString("\t\theader_up X-Fsw-Proto {scheme}\n")
	fmt.Fprintf(&b, "\t\theader_up X-Fsw-Key %s\n", proxyKey(c))
	b.WriteString("\t\tflush_interval -1\n")
	b.WriteString("\t}\n}\n")
	if h.HTTPSPort != 443 {
		// при нестандартном порту HTTPS явно перенаправляем с HTTP на нужный порт
		fmt.Fprintf(&b, "\nhttp://%s:%d {\n\tredir https://%s{uri} 308\n}\n", h.Domain, h.HTTPPort, site)
	}
	return b.String()
}

// --- управление процессом ---

type Caddy struct {
	mu      sync.Mutex
	gen     int
	proc    *os.Process
	done    chan struct{}
	state   string // off | running | error
	lastErr string
	since   time.Time
	ver     string
}

func newCaddy() *Caddy { return &Caddy{state: "off"} }

// Apply (пере)запускает Caddy под текущие настройки или останавливает его.
// Если Caddy сразу завершился с ошибкой, она возвращается (а попытки запуска продолжаются).
func (c *Caddy) Apply(cfg Config) error {
	c.Stop()
	if !cfg.HTTPS.Enabled {
		c.set("off", "")
		return nil
	}
	exe := caddyExe()
	if exe == "" {
		err := errors.New("caddy.exe не найден рядом с fileshare.exe — переустановите программу")
		c.set("error", err.Error())
		return err
	}
	if err := os.MkdirAll(filepath.Join(caddyDir(), "data"), 0o755); err != nil {
		return err
	}
	file := filepath.Join(caddyDir(), "Caddyfile")
	if err := os.WriteFile(file, []byte(buildCaddyfile(cfg)), 0o600); err != nil {
		return err
	}
	c.mu.Lock()
	c.gen++
	gen := c.gen
	c.mu.Unlock()
	early := make(chan error, 1)
	go c.supervise(gen, exe, file, early)
	select {
	case err := <-early:
		return err
	case <-time.After(3 * time.Second):
		return nil
	}
}

func (c *Caddy) set(state, msg string) {
	c.mu.Lock()
	c.state, c.lastErr, c.since = state, msg, time.Now()
	c.mu.Unlock()
}

func (c *Caddy) current(gen int) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.gen == gen
}

func openCaddyLog() (*os.File, error) {
	p := caddyLogPath()
	if st, err := os.Stat(p); err == nil && st.Size() > 5<<20 {
		os.Rename(p, p+".old")
	}
	return os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
}

func (c *Caddy) supervise(gen int, exe, file string, early chan<- error) {
	backoff := 5 * time.Second
	for attempt := 0; ; attempt++ {
		c.mu.Lock()
		if c.gen != gen {
			c.mu.Unlock()
			return
		}
		lf, err := openCaddyLog()
		if err != nil {
			c.mu.Unlock()
			c.set("error", err.Error())
			select {
			case early <- err:
			default:
			}
			return
		}
		cmd := exec.Command(exe, "run", "--config", file, "--adapter", "caddyfile")
		cmd.Dir = caddyDir()
		cmd.Env = append(os.Environ(), "XDG_DATA_HOME="+caddyDir(), "XDG_CONFIG_HOME="+caddyDir())
		cmd.Stdout, cmd.Stderr = lf, lf
		hideConsole(cmd)
		start := time.Now()
		if err = cmd.Start(); err != nil {
			lf.Close()
			c.mu.Unlock()
			c.set("error", "не удалось запустить caddy.exe: "+err.Error())
			select {
			case early <- err:
			default:
			}
		} else {
			jobAttach(cmd.Process)
			done := make(chan struct{})
			c.proc, c.done = cmd.Process, done
			c.state, c.lastErr, c.since = "running", "", start
			c.mu.Unlock()
			logf("Caddy запущен (pid %d)", cmd.Process.Pid)

			werr := cmd.Wait()
			lf.Close()
			close(done)
			c.mu.Lock()
			c.proc = nil
			if c.gen != gen {
				c.mu.Unlock()
				return
			}
			c.mu.Unlock()
			msg := lastCaddyError()
			if msg == "" {
				msg = fmt.Sprintf("caddy.exe завершился: %v", werr)
			}
			c.set("error", msg)
			logf("Caddy остановился: %s", msg)
			if attempt == 0 && time.Since(start) < 3*time.Second {
				select {
				case early <- errors.New(msg):
				default:
				}
			}
			if time.Since(start) > 10*time.Minute {
				backoff = 5 * time.Second
			}
		}
		// пауза перед перезапуском (прерывается при смене настроек)
		for t := time.Now().Add(backoff); time.Now().Before(t); {
			if !c.current(gen) {
				return
			}
			time.Sleep(500 * time.Millisecond)
		}
		if backoff *= 2; backoff > 5*time.Minute {
			backoff = 5 * time.Minute
		}
	}
}

// Stop останавливает Caddy и ждёт освобождения портов.
func (c *Caddy) Stop() {
	c.mu.Lock()
	c.gen++
	p, done := c.proc, c.done
	c.mu.Unlock()
	if p != nil {
		p.Kill()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
		}
	}
}

func (c *Caddy) version() string {
	c.mu.Lock()
	v := c.ver
	c.mu.Unlock()
	if v != "" {
		return v
	}
	exe := caddyExe()
	if exe == "" {
		return ""
	}
	cmd := exec.Command(exe, "version")
	hideConsole(cmd)
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	v = strings.Fields(strings.TrimSpace(string(out)) + " ")[0]
	c.mu.Lock()
	c.ver = v
	c.mu.Unlock()
	return v
}

// --- состояние для панели ---

type caddyLogLine struct {
	T     time.Time `json:"t"`
	Level string    `json:"level"`
	Msg   string    `json:"msg"`
}

type certInfo struct {
	Issuer    string    `json:"issuer"`
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
	DaysLeft  int       `json:"days_left"`
}

func (c *Caddy) Status(cfg Config) map[string]any {
	c.mu.Lock()
	st := map[string]any{"state": c.state, "error": c.lastErr, "since": c.since}
	c.mu.Unlock()
	st["caddy_path"] = caddyExe()
	st["caddy_version"] = c.version()
	st["caddyfile"] = filepath.Join(caddyDir(), "Caddyfile")
	st["log_path"] = caddyLogPath()
	if ci := findCert(cfg.HTTPS.Domain); ci != nil {
		st["cert"] = ci
	}
	st["log"] = tailCaddyLog(25)
	return st
}

// findCert ищет выданный сертификат в хранилище Caddy (Let's Encrypt или ZeroSSL).
func findCert(domain string) *certInfo {
	if domain == "" {
		return nil
	}
	files, _ := filepath.Glob(filepath.Join(caddyDir(), "data", "certificates", "*", domain, domain+".crt"))
	var best *certInfo
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		blk, _ := pem.Decode(b)
		if blk == nil {
			continue
		}
		crt, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			continue
		}
		if best == nil || crt.NotAfter.After(best.NotAfter) {
			iss := crt.Issuer.CommonName
			if len(crt.Issuer.Organization) > 0 {
				iss = crt.Issuer.Organization[0] + " (" + crt.Issuer.CommonName + ")"
			}
			best = &certInfo{Issuer: iss, NotBefore: crt.NotBefore, NotAfter: crt.NotAfter,
				DaysLeft: int(time.Until(crt.NotAfter).Hours() / 24)}
		}
	}
	return best
}

// readCaddyLog разбирает JSON-журнал Caddy (последние ~64 КБ).
func readCaddyLog() []caddyLogLine {
	f, err := os.Open(caddyLogPath())
	if err != nil {
		return nil
	}
	defer f.Close()
	if st, err := f.Stat(); err == nil && st.Size() > 64<<10 {
		f.Seek(st.Size()-64<<10, 0)
	}
	var out []caddyLogLine
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) != nil {
			lv := "info"
			if strings.HasPrefix(line, "Error") || strings.HasPrefix(line, "panic") {
				lv = "error"
			}
			out = append(out, caddyLogLine{Level: lv, Msg: line})
			continue
		}
		l := caddyLogLine{}
		l.Level, _ = m["level"].(string)
		if ts, ok := m["ts"].(float64); ok {
			l.T = time.Unix(int64(ts), int64((ts-float64(int64(ts)))*1e9))
		}
		msg, _ := m["msg"].(string)
		if lg, _ := m["logger"].(string); lg != "" {
			msg = lg + ": " + msg
		}
		for _, k := range []string{"identifier", "identifiers", "challenge_type", "address", "error"} {
			if v, ok := m[k]; ok {
				msg += fmt.Sprintf(" · %s: %v", k, v)
			}
		}
		l.Msg = msg
		if l.Level == "debug" {
			continue
		}
		out = append(out, l)
	}
	return out
}

func tailCaddyLog(n int) []caddyLogLine {
	l := readCaddyLog()
	if len(l) > n {
		l = l[len(l)-n:]
	}
	for i, j := 0, len(l)-1; i < j; i, j = i+1, j-1 {
		l[i], l[j] = l[j], l[i]
	}
	return l
}

func lastCaddyError() string {
	l := readCaddyLog()
	for i := len(l) - 1; i >= 0 && i >= len(l)-15; i-- {
		if l[i].Level == "error" || l[i].Level == "fatal" || l[i].Level == "panic" {
			return explainCaddyError(l[i].Msg)
		}
	}
	return ""
}

func explainCaddyError(msg string) string {
	low := strings.ToLower(msg)
	switch {
	case strings.Contains(low, "address already in use") || strings.Contains(low, "only one usage of each socket address"):
		return "порт уже занят другой программой (IIS, Skype, другой веб-сервер?) — " + msg
	case strings.Contains(low, "forbidden by its access permissions"):
		return "Windows запретила открыть порт (занят системой или зарезервирован) — " + msg
	}
	return msg
}

// --- доверие к запросам от своего Caddy ---

// fromProxy подставляет настоящий IP клиента, если запрос пришёл от нашего Caddy.
// Возвращает true, если исходное соединение клиента было по HTTPS.
func (a *App) fromProxy(r *http.Request) bool {
	real, key, proto := r.Header.Get("X-Fsw-Client"), r.Header.Get("X-Fsw-Key"), r.Header.Get("X-Fsw-Proto")
	for _, h := range []string{"X-Fsw-Client", "X-Fsw-Key", "X-Fsw-Proto", "X-Fsw-Secure"} {
		r.Header.Del(h)
	}
	if real == "" || key == "" {
		return false
	}
	ip := net.ParseIP(clientIP(r))
	if ip == nil || !ip.IsLoopback() {
		return false
	}
	if subtle.ConstantTimeCompare([]byte(key), []byte(proxyKey(a.conf()))) != 1 {
		return false
	}
	rip := net.ParseIP(real)
	if rip == nil {
		return false
	}
	r.RemoteAddr = net.JoinHostPort(rip.String(), "0")
	if proto == "https" {
		r.Header.Set("X-Fsw-Secure", "1")
		return true
	}
	return false
}

func isSecureReq(r *http.Request) bool { return r.TLS != nil || r.Header.Get("X-Fsw-Secure") == "1" }
