//go:build windows

package main

import (
	"os"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	jobOnce   sync.Once
	jobHandle windows.Handle
)

// jobAttach помещает дочерний процесс (caddy.exe) в объект задания с флагом
// KILL_ON_JOB_CLOSE: если служба FileShare Web аварийно завершится,
// Windows сама завершит Caddy и порты 80/443 не останутся занятыми.
func jobAttach(p *os.Process) {
	jobOnce.Do(func() {
		h, err := windows.CreateJobObject(nil, nil)
		if err != nil {
			logf("job object: %v", err)
			return
		}
		info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
		info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
		if _, err := windows.SetInformationJobObject(h, windows.JobObjectExtendedLimitInformation,
			uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
			logf("job object: %v", err)
			windows.CloseHandle(h)
			return
		}
		jobHandle = h
	})
	if jobHandle == 0 || p == nil {
		return
	}
	ph, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(p.Pid))
	if err != nil {
		return
	}
	defer windows.CloseHandle(ph)
	if err := windows.AssignProcessToJobObject(jobHandle, ph); err != nil {
		logf("job object: %v", err)
	}
}
