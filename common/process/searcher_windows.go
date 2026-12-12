package process

import (
	"context"
	"net/netip"
	"sync"
	"syscall"
	"unsafe"

	"github.com/sagernet/sing-box/adapter"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/winiphlpapi"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var _ Searcher = (*windowsSearcher)(nil)

type windowsSearcher struct{}

func NewSearcher(_ Config) (Searcher, error) {
	err := initWin32API()
	if err != nil {
		return nil, E.Cause(err, "init win32 api")
	}
	return &windowsSearcher{}, nil
}

func initWin32API() error {
	return winiphlpapi.LoadExtendedTable()
}

func (s *windowsSearcher) ResetCache() {
}

func (s *windowsSearcher) Close() error {
	return nil
}

func (s *windowsSearcher) FindProcessInfo(ctx context.Context, network string, source netip.AddrPort, destination netip.AddrPort, level FindLevel) (*adapter.ConnectionOwner, error) {
	owner, err := winiphlpapi.FindSocketOwner(network, source, destination)
	if err != nil {
		return nil, err
	}
	if level < FindLevelPath {
		return &adapter.ConnectionOwner{ProcessID: owner.Pid, UserId: -1}, nil
	}
	path, err := getProcessPath(owner.Pid)
	if err != nil {
		return &adapter.ConnectionOwner{ProcessID: owner.Pid, UserId: -1}, err
	}
	processPaths := []string{path}
	if owner.ServiceName != "" {
		servicePath, serviceErr := getServiceDLLPath(owner.ServiceName)
		if serviceErr == nil {
			processPaths = []string{servicePath, path}
		}
	}
	return &adapter.ConnectionOwner{ProcessID: owner.Pid, ProcessPaths: processPaths, UserId: -1}, nil
}

func getServiceDLLPath(serviceName string) (string, error) {
	serviceKeyPath := `SYSTEM\CurrentControlSet\Services\` + serviceName
	var lastErr error
	for _, keyPath := range []string{serviceKeyPath + `\Parameters`, serviceKeyPath} {
		key, err := registry.OpenKey(registry.LOCAL_MACHINE, keyPath, registry.QUERY_VALUE)
		if err != nil {
			lastErr = err
			continue
		}
		value, valueType, err := key.GetStringValue("ServiceDll")
		key.Close()
		if err != nil {
			lastErr = err
			continue
		}
		if valueType == registry.EXPAND_SZ {
			return registry.ExpandString(value)
		}
		return value, nil
	}
	return "", lastErr
}

func getProcessPath(pid uint32) (string, error) {
	switch pid {
	case 0:
		return ":System Idle Process", nil
	case 4:
		return ":System", nil
	}
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err == windows.ERROR_ACCESS_DENIED {
		return getProcessPathByID(pid)
	}
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(handle)
	size := uint32(syscall.MAX_LONG_PATH)
	buf := make([]uint16, syscall.MAX_LONG_PATH)
	err = windows.QueryFullProcessImageName(handle, 0, &buf[0], &size)
	if err != nil {
		return "", err
	}
	return windows.UTF16ToString(buf[:size]), nil
}

// SystemProcessIdInformation is undocumented; it reads the image name without
// opening the process, so a non-elevated Core can name service processes.
const systemProcessIDInformationClass = 0x58

type systemProcessIDInformation struct {
	ProcessID uintptr
	ImageName windows.NTUnicodeString
}

var (
	dosDevicesAccess sync.Mutex
	dosDevices       map[string]string
)

func getProcessPathByID(pid uint32) (string, error) {
	buf := make([]uint16, syscall.MAX_LONG_PATH-1)
	info := systemProcessIDInformation{ProcessID: uintptr(pid)}
	info.ImageName.MaximumLength = uint16(len(buf) * 2)
	info.ImageName.Buffer = &buf[0]
	err := windows.NtQuerySystemInformation(systemProcessIDInformationClass, unsafe.Pointer(&info), uint32(unsafe.Sizeof(info)), nil)
	if err != nil {
		return "", E.Cause(err, "query image name of process ", pid)
	}
	devicePath := windows.UTF16ToString(buf[:info.ImageName.Length/2])
	dosDevicesAccess.Lock()
	defer dosDevicesAccess.Unlock()
	path, loaded := dosPathFromDevicePath(devicePath, dosDevices)
	if !loaded {
		dosDevices = loadDOSDevices()
		path, loaded = dosPathFromDevicePath(devicePath, dosDevices)
	}
	if !loaded {
		return "", E.New("no drive for image path ", devicePath)
	}
	return path, nil
}

func loadDOSDevices() map[string]string {
	devices := make(map[string]string)
	drives, _ := windows.GetLogicalDrives()
	target := make([]uint16, windows.MAX_PATH)
	for i := range 26 {
		if drives&(1<<i) == 0 {
			continue
		}
		drive := string(rune('A'+i)) + ":"
		n, err := windows.QueryDosDevice(windows.StringToUTF16Ptr(drive), &target[0], uint32(len(target)))
		if err == nil {
			devices[windows.UTF16ToString(target[:n])] = drive
		}
	}
	return devices
}
