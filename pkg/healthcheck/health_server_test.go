package healthcheck

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cloudnativelabs/kube-router/v2/pkg/options"
)

// freeTCPPort asks the kernel for a free port on the given IP and releases it again
func freeTCPPort(t *testing.T, ip string) (uint16, bool) {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", net.JoinHostPort(ip, "0"))
	if err != nil {
		return 0, false
	}
	defer func() { _ = ln.Close() }()
	return uint16(ln.Addr().(*net.TCPAddr).Port), true //nolint:gosec // port always fits in uint16
}

// Test_RunServerListensOnConfiguredAddress makes sure the health endpoint is actually reachable for every address
// form accepted by --health-addr, including bare and bracketed IPv6 addresses
func Test_RunServerListensOnConfiguredAddress(t *testing.T) {
	tests := []struct {
		name     string
		addr     string
		listenIP string
	}{
		{name: "IPv4", addr: "127.0.0.1", listenIP: "127.0.0.1"},
		{name: "bare IPv6", addr: "::1", listenIP: "::1"},
		{name: "bracketed IPv6", addr: "[::1]", listenIP: "::1"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			port, ok := freeTCPPort(t, tt.listenIP)
			if !ok {
				t.Skipf("%s not available on this host", tt.listenIP)
			}

			config := options.NewKubeRouterConfig()
			config.HealthAddr = tt.addr
			config.HealthPort = port
			hc, err := NewHealthController(config)
			if err != nil {
				t.Fatalf("failed to create health controller: %v", err)
			}
			hc.Status.Healthy = true

			stopCh := make(chan struct{})
			var wg sync.WaitGroup
			wg.Add(1)
			go hc.RunServer(stopCh, &wg)
			defer func() {
				close(stopCh)
				wg.Wait()
			}()

			url := fmt.Sprintf("http://%s/healthz", net.JoinHostPort(tt.listenIP, strconv.FormatUint(uint64(port), 10)))
			client := &http.Client{Timeout: time.Second}
			var lastErr error
			for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); {
				req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
				if err != nil {
					t.Fatalf("failed to build request: %v", err)
				}
				resp, err := client.Do(req)
				if err == nil {
					_ = resp.Body.Close()
					if resp.StatusCode != http.StatusOK {
						t.Fatalf("GET %s returned %d, want %d", url, resp.StatusCode, http.StatusOK)
					}
					return
				}
				lastErr = err
				if !strings.Contains(err.Error(), "connection refused") {
					break
				}
				time.Sleep(50 * time.Millisecond)
			}
			t.Fatalf("health server never became reachable at %s: %v", url, lastErr)
		})
	}
}
