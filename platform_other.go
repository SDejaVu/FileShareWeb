//go:build !windows

package main

import (
	"errors"
	"os"
	"os/exec"
	"strings"
)

func isWindowsService() bool                  { return false }
func runAsService()                           {}
func firewallRule(kind, port string, on bool) {}
func restartServiceIfRunning()                {}

func isHiddenFile(fi os.FileInfo) bool {
	return fi != nil && strings.HasPrefix(fi.Name(), ".")
}

func listRoots() []string { return []string{"/"} }

func hideConsole(cmd *exec.Cmd) {}

func cmdInstall(args []string) error {
	if _, err := prepareConfig(args); err != nil {
		return err
	}
	return errors.New("установка службы поддерживается только в Windows; используйте `run`")
}

func cmdUninstall() error { return errors.New("только Windows") }

func jobAttach(p *os.Process) {}
