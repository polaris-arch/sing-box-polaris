package process

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDOSPathFromDevicePath(t *testing.T) {
	devices := map[string]string{`\Device\HarddiskVolume3`: "C:", `\Device\HarddiskVolume12`: "D:"}
	for _, test := range []struct {
		devicePath string
		path       string
	}{
		{`\Device\HarddiskVolume3\Windows\System32\svchost.exe`, `C:\Windows\System32\svchost.exe`},
		{`\Device\HarddiskVolume12\Tools\curl.exe`, `D:\Tools\curl.exe`},
		{`\Device\HarddiskVolume1\Windows\System32\svchost.exe`, ""},
		{`\Device\HarddiskVolume31\Windows\System32\svchost.exe`, ""},
		{`\Device\Mup\server\share\app.exe`, ""},
		{`C:\Windows\System32\svchost.exe`, ""},
	} {
		path, loaded := dosPathFromDevicePath(test.devicePath, devices)
		require.Equal(t, test.path, path, test.devicePath)
		require.Equal(t, test.path != "", loaded, test.devicePath)
	}
}
