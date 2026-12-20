//go:build linux

package settings

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
)

var wpaSocketCounter atomic.Uint64

type wpaSupplicantMonitor struct {
	callback func(context.Context)
	cancel   context.CancelFunc
	sockets  []*net.UnixConn
	workers  sync.WaitGroup
}

func wpaSocketPaths() []string {
	var paths []string
	var previousDir os.FileInfo
	for _, dir := range []string{"/run/wpa_supplicant", "/var/run/wpa_supplicant"} {
		info, err := os.Stat(dir)
		if err != nil || (previousDir != nil && os.SameFile(info, previousDir)) {
			continue
		}
		previousDir = info
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			path := filepath.Join(dir, entry.Name())
			info, err := os.Stat(path)
			if err == nil && info.Mode()&os.ModeSocket != 0 {
				paths = append(paths, path)
			}
		}
	}
	return paths
}

func newWpaSupplicantMonitor(callback func(context.Context)) (WIFIMonitor, error) {
	return &wpaSupplicantMonitor{callback: callback}, nil
}

func dialWPA(path string) (*net.UnixConn, error) {
	id := wpaSocketCounter.Add(1)
	local := &net.UnixAddr{Name: fmt.Sprintf("@sing-box-wpa-%d-%d", os.Getpid(), id), Net: "unixgram"}
	remote := &net.UnixAddr{Name: path, Net: "unixgram"}
	return net.DialUnix("unixgram", local, remote)
}

func (m *wpaSupplicantMonitor) ReadWIFIState(ctx context.Context) adapter.WIFIState {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var state adapter.WIFIState
	for _, path := range wpaSocketPaths() {
		ssid, bssid := m.readStatus(ctx, path)
		addWIFIAssociation(&state, ssid, bssid)
	}
	return state
}

func (m *wpaSupplicantMonitor) readStatus(ctx context.Context, path string) (string, string) {
	if ctx.Err() != nil {
		return "", ""
	}
	conn, err := dialWPA(path)
	if err != nil {
		return "", ""
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	conn.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Now()) })
	defer stop()

	status, err := m.sendCommand(conn, "STATUS")
	if err != nil {
		return "", ""
	}

	var ssid, bssid string
	var connected, station bool
	scanner := bufio.NewScanner(strings.NewReader(status))
	for scanner.Scan() {
		line := scanner.Text()
		if after, ok := strings.CutPrefix(line, "wpa_state="); ok {
			connected = after == "COMPLETED"
		} else if after, ok := strings.CutPrefix(line, "mode="); ok {
			station = after == "station"
		} else if after, ok := strings.CutPrefix(line, "ssid="); ok {
			ssid = decodeWPASSID(after)
		} else if after, ok := strings.CutPrefix(line, "bssid="); ok {
			bssid = after
		}
	}

	if !connected || !station || ssid == "" {
		return "", ""
	}

	return ssid, strings.ToUpper(strings.ReplaceAll(bssid, ":", ""))
}

// STATUS reports the SSID as a printable escaped byte string.
func decodeWPASSID(value string) string {
	if !strings.Contains(value, "\\") {
		return value
	}
	var ssid strings.Builder
	for value != "" {
		if rest, ok := strings.CutPrefix(value, `\e`); ok {
			ssid.WriteByte(0x1b)
			value = rest
			continue
		}
		character, multibyte, rest, err := strconv.UnquoteChar(value, '"')
		if err != nil {
			return ""
		}
		if multibyte {
			ssid.WriteRune(character)
		} else {
			ssid.WriteByte(byte(character))
		}
		value = rest
	}
	return ssid.String()
}

// sendCommand sends a command to wpa_supplicant and returns the response.
// Commands are sent without trailing newlines per the wpa_supplicant control
// interface protocol - the official wpa_ctrl.c sends raw command strings.
func (m *wpaSupplicantMonitor) sendCommand(conn *net.UnixConn, command string) (string, error) {
	_, err := conn.Write([]byte(command))
	if err != nil {
		return "", err
	}

	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return "", err
	}

	response := string(buf[:n])
	if strings.HasPrefix(response, "FAIL") {
		return "", os.ErrInvalid
	}

	return response, nil
}

func (m *wpaSupplicantMonitor) Start() error {
	if m.callback == nil {
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.cancel = cancel
	for _, path := range wpaSocketPaths() {
		conn, err := dialWPA(path)
		if err != nil {
			continue
		}
		conn.SetDeadline(time.Now().Add(time.Second))
		reply, err := m.sendCommand(conn, "ATTACH")
		if err != nil || strings.TrimSpace(reply) != "OK" {
			conn.Close()
			continue
		}
		conn.SetDeadline(time.Time{})
		m.sockets = append(m.sockets, conn)
		m.workers.Add(1)
		go m.monitorEvents(ctx, conn)
	}
	return nil
}

func (m *wpaSupplicantMonitor) monitorEvents(ctx context.Context, conn *net.UnixConn) {
	defer m.workers.Done()
	buf := make([]byte, 4096)
	for {
		n, err := conn.Read(buf)
		if err != nil || ctx.Err() != nil {
			return
		}
		message := string(buf[:n])
		if strings.Contains(message, "CTRL-EVENT-CONNECTED") || strings.Contains(message, "CTRL-EVENT-DISCONNECTED") ||
			strings.Contains(message, "CTRL-EVENT-TERMINATING") {
			m.callback(ctx)
		}
	}
}

func (m *wpaSupplicantMonitor) Close() error {
	if m.cancel != nil {
		m.cancel()
	}
	for _, conn := range m.sockets {
		conn.SetWriteDeadline(time.Now().Add(time.Second))
		conn.Write([]byte("DETACH"))
		conn.Close()
	}
	m.workers.Wait()
	return nil
}
