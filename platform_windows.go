//go:build windows

package main

import (
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

func isWindowsService() bool {
	ok, err := svc.IsWindowsService()
	return err == nil && ok
}

type winService struct{}

func (winService) Execute(args []string, req <-chan svc.ChangeRequest, st chan<- svc.Status) (bool, uint32) {
	st <- svc.Status{State: svc.StartPending}
	a, err := newApp()
	if err == nil {
		err = a.Start()
	}
	if err != nil {
		logf("ошибка запуска: %v", err)
		return true, 1
	}
	st <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for c := range req {
		switch c.Cmd {
		case svc.Interrogate:
			st <- c.CurrentStatus
		case svc.Stop, svc.Shutdown:
			st <- svc.Status{State: svc.StopPending}
			a.Stop()
			return false, 0
		}
	}
	return false, 0
}

func runAsService() {
	if err := svc.Run(serviceName, winService{}); err != nil {
		logf("служба: %v", err)
	}
}

func isHiddenFile(fi os.FileInfo) bool {
	if fi == nil {
		return false
	}
	if d, ok := fi.Sys().(*syscall.Win32FileAttributeData); ok {
		return d.FileAttributes&(syscall.FILE_ATTRIBUTE_HIDDEN|syscall.FILE_ATTRIBUTE_SYSTEM) != 0
	}
	return false
}

func listRoots() []string {
	var out []string
	for c := 'C'; c <= 'Z'; c++ {
		d := string(c) + `:\`
		if _, err := os.Stat(d); err == nil {
			out = append(out, d)
		}
	}
	return out
}

func hideConsole(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000} // CREATE_NO_WINDOW
}

func netsh(args ...string) error {
	cmd := exec.Command("netsh", args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return cmd.Run()
}

// firewallRule создаёт (или удаляет) входящее правило брандмауэра для порта.
func firewallRule(kind, port string, enable bool) {
	name := "FileShare Web (" + map[string]string{"public": "раздача файлов", "admin": "панель управления",
		"https": "HTTPS", "http": "HTTP для Let's Encrypt"}[kind] + ")"
	netsh("advfirewall", "firewall", "delete", "rule", "name="+name)
	if enable && port != "" {
		if err := netsh("advfirewall", "firewall", "add", "rule", "name="+name, "dir=in", "action=allow",
			"protocol=TCP", "localport="+port, "profile=any"); err != nil {
			logf("брандмауэр: %v", err)
		}
	}
}

func waitState(s *mgr.Service, want svc.State, d time.Duration) {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		q, err := s.Query()
		if err != nil || q.State == want {
			return
		}
		time.Sleep(300 * time.Millisecond)
	}
}

func cmdInstall(args []string) error {
	c, err := prepareConfig(args)
	if err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("нужны права администратора: %w", err)
	}
	defer m.Disconnect()

	s, err := m.OpenService(serviceName)
	if err == nil {
		// обновление: останавливаем и переписываем путь к exe
		s.Control(svc.Stop)
		waitState(s, svc.Stopped, 15*time.Second)
		cfg, _ := s.Config()
		cfg.BinaryPathName = `"` + exe + `"`
		cfg.StartType = mgr.StartAutomatic
		s.UpdateConfig(cfg)
	} else {
		s, err = m.CreateService(serviceName, exe, mgr.Config{
			DisplayName:      "FileShare Web — файловый веб-сервер",
			Description:      "Анонимный доступ к выбранным папкам только для чтения по HTTP, журнал подключений и скачиваний.",
			StartType:        mgr.StartAutomatic,
			DelayedAutoStart: true,
		})
		if err != nil {
			return fmt.Errorf("не удалось создать службу: %w", err)
		}
	}
	defer s.Close()
	s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 10 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
	}, 86400)

	firewallRule("public", portOf(c.PublicAddr), true)
	firewallRule("admin", portOf(c.AdminAddr), !isLoopbackAddr(c.AdminAddr))
	httpsFirewall(c)

	if err := s.Start(); err != nil {
		return fmt.Errorf("служба создана, но не запустилась: %w (см. %s\\service.log)", err, dataDir())
	}
	waitState(s, svc.Running, 10*time.Second)
	q, _ := s.Query()
	if q.State != svc.Running {
		return fmt.Errorf("служба не запустилась, см. %s\\service.log", dataDir())
	}
	fmt.Println("Служба установлена и запущена. Панель:", adminURL(c))
	return nil
}

func cmdUninstall() error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("нужны права администратора: %w", err)
	}
	defer m.Disconnect()
	if s, err := m.OpenService(serviceName); err == nil {
		s.Control(svc.Stop)
		waitState(s, svc.Stopped, 15*time.Second)
		if err := s.Delete(); err != nil {
			s.Close()
			return err
		}
		s.Close()
	}
	firewallRule("public", "", false)
	firewallRule("admin", "", false)
	firewallRule("https", "", false)
	firewallRule("http", "", false)
	fmt.Println("Служба удалена.")
	return nil
}

func restartServiceIfRunning() {
	m, err := mgr.Connect()
	if err != nil {
		return
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return
	}
	defer s.Close()
	if q, err := s.Query(); err == nil && q.State == svc.Running {
		s.Control(svc.Stop)
		waitState(s, svc.Stopped, 15*time.Second)
		s.Start()
		fmt.Println("Служба перезапущена.")
	}
}
