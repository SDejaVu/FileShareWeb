package main

import (
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

func setupLog(console bool) {
	dir := dataDir()
	os.MkdirAll(dir, 0o755)
	p := filepath.Join(dir, "service.log")
	if st, err := os.Stat(p); err == nil && st.Size() > 5<<20 {
		os.Rename(p, p+".old")
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return
	}
	if console {
		log.SetOutput(io.MultiWriter(os.Stderr, f))
	} else {
		log.SetOutput(f)
	}
}

func usage() {
	fmt.Printf(`FileShare Web %s — анонимный веб-доступ к папкам только для чтения

Команды:
  fileshare run                 запустить в консоли (Ctrl+C — остановить)
  fileshare install [параметры] установить и запустить службу Windows
      -port 8080                порт раздачи файлов
      -admin-port 8090          порт панели управления
      -admin-remote             разрешить вход в панель с других компьютеров
      -password-file путь       файл с паролем администратора
      -share путь               добавить общую папку
      -https-domain имя         включить HTTPS (Caddy + Let's Encrypt) для домена
      -https-email адрес        e-mail для Let's Encrypt (необязательно)
      -https-off                выключить HTTPS
  fileshare uninstall           остановить и удалить службу
  fileshare passwd ПАРОЛЬ       сменить пароль администратора
  fileshare adminurl            показать адрес панели управления
  fileshare httpsinfo [domain|email|enabled]  показать настройки HTTPS

Настройки и журналы: %s
`, version, dataDir())
}

func main() {
	if isWindowsService() {
		setupLog(false)
		runAsService()
		return
	}
	cmd := "run"
	if len(os.Args) > 1 {
		cmd = strings.TrimLeft(os.Args[1], "-/")
	}
	var err error
	switch cmd {
	case "run":
		err = runConsole()
	case "install":
		setupLog(true)
		err = cmdInstall(os.Args[2:])
	case "uninstall":
		setupLog(true)
		err = cmdUninstall()
	case "passwd":
		err = cmdPasswd(os.Args[2:])
	case "adminurl":
		c, e := loadConfig(filepath.Join(dataDir(), "config.json"))
		if e == nil {
			fmt.Print(adminURL(c))
		}
		err = e
	case "httpsinfo":
		c, e := loadConfig(filepath.Join(dataDir(), "config.json"))
		if e == nil {
			what := ""
			if len(os.Args) > 2 {
				what = os.Args[2]
			}
			switch what {
			case "domain":
				fmt.Print(c.HTTPS.Domain)
			case "email":
				fmt.Print(c.HTTPS.Email)
			case "enabled":
				fmt.Print(map[bool]string{true: "1", false: "0"}[c.HTTPS.Enabled])
			default:
				fmt.Printf("enabled=%v domain=%s email=%s http_port=%d https_port=%d\n", c.HTTPS.Enabled, c.HTTPS.Domain, c.HTTPS.Email, c.HTTPS.HTTPPort, c.HTTPS.HTTPSPort)
			}
		}
		err = e
	case "help", "h", "?":
		usage()
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "Ошибка:", err)
		os.Exit(1)
	}
}

func adminURL(c Config) string {
	return "http://127.0.0.1:" + portOf(c.AdminAddr) + "/"
}

func runConsole() error {
	setupLog(true)
	a, err := newApp()
	if err != nil {
		return err
	}
	if err := a.Start(); err != nil {
		return err
	}
	c := a.conf()
	fmt.Printf("\nРаздача:  http://<этот-компьютер>:%s/\nПанель:   %s\nCtrl+C — остановить\n\n", portOf(c.PublicAddr), adminURL(c))
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
	<-ch
	a.Stop()
	return nil
}

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ";") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

// prepareConfig применяет параметры установки к config.json.
func prepareConfig(args []string) (Config, error) {
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	port := fs.Int("port", 0, "")
	admPort := fs.Int("admin-port", 0, "")
	remote := fs.Bool("admin-remote", false, "")
	pwFile := fs.String("password-file", "", "")
	var shares multiFlag
	fs.Var(&shares, "share", "")
	httpsDomain := fs.String("https-domain", "", "")
	httpsEmail := fs.String("https-email", "", "")
	httpsOff := fs.Bool("https-off", false, "")
	if err := fs.Parse(args); err != nil {
		return Config{}, err
	}
	path := filepath.Join(dataDir(), "config.json")
	c, err := loadConfig(path)
	if err != nil {
		return c, err
	}
	if *port > 0 {
		c.PublicAddr = ":" + strconv.Itoa(*port)
	}
	if *admPort > 0 {
		host := "127.0.0.1"
		if *remote {
			host = ""
		}
		c.AdminAddr = net.JoinHostPort(host, strconv.Itoa(*admPort))
	}
	if *pwFile != "" {
		pw, err := readPasswordFile(*pwFile)
		if err != nil {
			return c, err
		}
		if pw != "" {
			c.AdminPassHash = hashPassword(pw)
		}
	}
	for _, p := range shares {
		p = strings.TrimRight(strings.TrimSpace(p), `\/`)
		if p == "" {
			continue
		}
		if len(p) == 2 && p[1] == ':' {
			p += `\`
		}
		st, err := os.Stat(p)
		if err != nil || !st.IsDir() {
			return c, fmt.Errorf("папка не найдена: %s", p)
		}
		exists := false
		for _, s := range c.Shares {
			if strings.EqualFold(s.Path, p) {
				exists = true
			}
		}
		if exists {
			continue
		}
		name := filepath.Base(p)
		if name == "" || name == `\` || name == "." || strings.Contains(name, ":") {
			name = "Диск_" + strings.TrimRight(strings.ReplaceAll(p, ":", ""), `\`)
		}
		base, n := name, 2
		for {
			dup := false
			for _, s := range c.Shares {
				if strings.EqualFold(s.Name, name) {
					dup = true
				}
			}
			if !dup {
				break
			}
			name = fmt.Sprintf("%s_%d", base, n)
			n++
		}
		c.Shares = append(c.Shares, Share{Name: name, Path: p})
	}
	if portOf(c.PublicAddr) == portOf(c.AdminAddr) {
		return c, fmt.Errorf("порты раздачи и панели совпадают")
	}
	if *httpsOff {
		c.HTTPS.Enabled = false
	}
	if d := strings.TrimSpace(*httpsDomain); d != "" {
		c.HTTPS.Enabled = true
		c.HTTPS.Domain = d
	}
	if *httpsEmail != "" {
		c.HTTPS.Email = *httpsEmail
	}
	c.normalize()
	if err := validateHTTPS(c.HTTPS, c); err != nil {
		return c, fmt.Errorf("HTTPS: %w", err)
	}
	return c, saveConfig(path, c)
}

func cmdPasswd(args []string) error {
	if len(args) < 1 || len(args[0]) < 6 {
		return fmt.Errorf("укажите пароль не короче 6 символов")
	}
	path := filepath.Join(dataDir(), "config.json")
	c, err := loadConfig(path)
	if err != nil {
		return err
	}
	c.AdminPassHash = hashPassword(args[0])
	if err := saveConfig(path, c); err != nil {
		return err
	}
	fmt.Println("Пароль изменён.")
	restartServiceIfRunning()
	return nil
}
