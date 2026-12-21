package healthcheck

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/cloudnativelabs/kube-router/v2/pkg/options"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testSyncPeriod = 10 * time.Second

// newTestHealthController enables every loop and stamps every beat fresh, so a test only has to
// age the one component it cares about
func newTestHealthController(t *testing.T) *HealthController {
	t.Helper()

	config := options.NewKubeRouterConfig()
	config.RunFirewall = true
	config.RunRouter = true
	config.RunServiceProxy = true
	config.RunLoadBalancer = true
	config.MetricsEnabled = true
	config.IPTablesSyncPeriod = testSyncPeriod
	config.IpvsSyncPeriod = testSyncPeriod
	config.RoutesSyncPeriod = testSyncPeriod
	config.InjectedRoutesSyncPeriod = testSyncPeriod
	config.LoadBalancerSyncPeriod = testSyncPeriod

	hc, err := NewHealthController(config)
	if err != nil {
		t.Fatalf("failed to create health controller: %v", err)
	}
	hc.SetAlive()
	// The route syncer's clock only starts with its first beat
	hc.HandleHeartbeat(&ControllerHeartbeat{Component: RouteSyncController, LastHeartBeat: time.Now()})

	return hc
}

// Test_CheckHealthStaleness walks each controller's syncPeriod + TTL + graceTime boundary
func Test_CheckHealthStaleness(t *testing.T) {
	// Bracket the boundary rather than land on it, so wall clock jitter can't flake the test
	justInside := testSyncPeriod + defaultGraceTimeDuration - (500 * time.Millisecond)
	justOutside := testSyncPeriod + defaultGraceTimeDuration + (500 * time.Millisecond)

	tests := []struct {
		name string
		age  func(hs *HealthStats, age time.Duration)
	}{
		{
			name: "network policy controller",
			age:  func(hs *HealthStats, age time.Duration) { hs.NetworkPolicyControllerAlive = time.Now().Add(-age) },
		},
		{
			name: "network routes controller",
			age:  func(hs *HealthStats, age time.Duration) { hs.NetworkRoutingControllerAlive = time.Now().Add(-age) },
		},
		{
			name: "route sync controller",
			age:  func(hs *HealthStats, age time.Duration) { hs.RouteSyncControllerAlive = time.Now().Add(-age) },
		},
		{
			name: "network services controller",
			age:  func(hs *HealthStats, age time.Duration) { hs.NetworkServicesControllerAlive = time.Now().Add(-age) },
		},
		{
			name: "load balancer controller",
			age:  func(hs *HealthStats, age time.Duration) { hs.LoadBalancerControllerAlive = time.Now().Add(-age) },
		},
	}

	for _, tt := range tests {
		t.Run(tt.name+" stays healthy inside its window", func(t *testing.T) {
			hc := newTestHealthController(t)
			tt.age(&hc.Status, justInside)
			assert.True(t, hc.CheckHealth(), "a heartbeat inside the staleness window should keep kube-router healthy")
		})

		t.Run(tt.name+" goes unhealthy outside its window", func(t *testing.T) {
			hc := newTestHealthController(t)
			tt.age(&hc.Status, justOutside)
			assert.False(t, hc.CheckHealth(), "a heartbeat past the staleness window should mark kube-router unhealthy")
		})
	}
}

// Test_CheckHealthBeforeRouteSyncStarts covers setup that outlasts the route syncer's window, like
// the per-node EC2 calls the routes controller makes on AWS before it starts the route syncer
func Test_CheckHealthBeforeRouteSyncStarts(t *testing.T) {
	newStartingHealthController := func(t *testing.T, setup time.Duration) *HealthController {
		t.Helper()
		hc := newTestHealthController(t)
		hc.Config.RoutesSyncPeriod = 5 * testSyncPeriod
		hc.Status.RouteSyncControllerAliveTTL = 0
		hc.Status.RouteSyncControllerAlive = time.Now().Add(-setup)
		hc.Status.NetworkRoutingControllerAlive = time.Now().Add(-setup)
		return hc
	}

	t.Run("slow setup stays healthy", func(t *testing.T) {
		hc := newStartingHealthController(t, 3*testSyncPeriod)
		assert.True(t, hc.CheckHealth(), "a route syncer that hasn't started yet should not affect health")
	})

	t.Run("hung setup goes unhealthy", func(t *testing.T) {
		hc := newStartingHealthController(t, 6*testSyncPeriod)
		assert.False(t, hc.CheckHealth(), "the routes controller's window should still catch a hung setup")
	})

	t.Run("a route syncer that stops after its first beat goes unhealthy", func(t *testing.T) {
		hc := newStartingHealthController(t, testSyncPeriod)
		hc.HandleHeartbeat(&ControllerHeartbeat{Component: RouteSyncController, LastHeartBeat: time.Now()})
		assert.True(t, hc.CheckHealth(), "the first beat should leave kube-router healthy")

		hc.Status.RouteSyncControllerAlive = time.Now().Add(-3 * testSyncPeriod)
		assert.False(t, hc.CheckHealth(), "the first beat should start the route syncer's staleness window")
	})
}

// Test_CheckHealthIgnoresDisabledControllers guards against reporting unhealthy for a loop the
// operator never asked us to run, which therefore never beats
func Test_CheckHealthIgnoresDisabledControllers(t *testing.T) {
	stale := time.Now().Add(-time.Hour)

	tests := []struct {
		name    string
		disable func(config *options.KubeRouterConfig)
		age     func(hs *HealthStats)
	}{
		{
			name:    "firewall disabled",
			disable: func(config *options.KubeRouterConfig) { config.RunFirewall = false },
			age:     func(hs *HealthStats) { hs.NetworkPolicyControllerAlive = stale },
		},
		{
			name:    "router disabled",
			disable: func(config *options.KubeRouterConfig) { config.RunRouter = false },
			age: func(hs *HealthStats) {
				hs.NetworkRoutingControllerAlive = stale
				hs.RouteSyncControllerAlive = stale
			},
		},
		{
			name:    "service proxy disabled",
			disable: func(config *options.KubeRouterConfig) { config.RunServiceProxy = false },
			age:     func(hs *HealthStats) { hs.NetworkServicesControllerAlive = stale },
		},
		{
			name:    "load balancer disabled",
			disable: func(config *options.KubeRouterConfig) { config.RunLoadBalancer = false },
			age:     func(hs *HealthStats) { hs.LoadBalancerControllerAlive = stale },
		},
		{
			name:    "metrics disabled",
			disable: func(config *options.KubeRouterConfig) { config.MetricsEnabled = false },
			age:     func(hs *HealthStats) { hs.MetricsControllerAlive = stale },
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hc := newTestHealthController(t)
			tt.disable(hc.Config)
			tt.age(&hc.Status)

			assert.True(t, hc.CheckHealth(), "a disabled controller's stale heartbeat should not affect health")
		})
	}
}

// Test_HandleHeartbeatSeedsTTL covers the only state carried between calls, which is that the first
// beat seeds the TTL and later beats advance the timestamp without touching it
func Test_HandleHeartbeatSeedsTTL(t *testing.T) {
	components := []struct {
		name      string
		component int
		alive     func(hs *HealthStats) time.Time
		ttl       func(hs *HealthStats) time.Duration
	}{
		{
			name:      "NetworkPolicyController",
			component: NetworkPolicyController,
			alive:     func(hs *HealthStats) time.Time { return hs.NetworkPolicyControllerAlive },
			ttl:       func(hs *HealthStats) time.Duration { return hs.NetworkPolicyControllerAliveTTL },
		},
		{
			name:      "NetworkRoutesController",
			component: NetworkRoutesController,
			alive:     func(hs *HealthStats) time.Time { return hs.NetworkRoutingControllerAlive },
			ttl:       func(hs *HealthStats) time.Duration { return hs.NetworkRoutingControllerAliveTTL },
		},
		{
			name:      "RouteSyncController",
			component: RouteSyncController,
			alive:     func(hs *HealthStats) time.Time { return hs.RouteSyncControllerAlive },
			ttl:       func(hs *HealthStats) time.Duration { return hs.RouteSyncControllerAliveTTL },
		},
		{
			name:      "NetworkServicesController",
			component: NetworkServicesController,
			alive:     func(hs *HealthStats) time.Time { return hs.NetworkServicesControllerAlive },
			ttl:       func(hs *HealthStats) time.Duration { return hs.NetworkServicesControllerAliveTTL },
		},
		{
			name:      "LoadBalancerController",
			component: LoadBalancerController,
			alive:     func(hs *HealthStats) time.Time { return hs.LoadBalancerControllerAlive },
			ttl:       func(hs *HealthStats) time.Duration { return hs.LoadBalancerControllerAliveTTL },
		},
		{
			name:      "HairpinController",
			component: HairpinController,
			alive:     func(hs *HealthStats) time.Time { return hs.HairpinControllerAlive },
			ttl:       func(hs *HealthStats) time.Duration { return hs.HairpinControllerAliveTTL },
		},
	}

	for _, tt := range components {
		t.Run(tt.name, func(t *testing.T) {
			hc, err := NewHealthController(options.NewKubeRouterConfig())
			if err != nil {
				t.Fatalf("failed to create health controller: %v", err)
			}

			first := time.Now()
			hc.HandleHeartbeat(&ControllerHeartbeat{Component: tt.component, LastHeartBeat: first})
			seededTTL := tt.ttl(&hc.Status)

			assert.Equal(t, first, tt.alive(&hc.Status), "the first heartbeat should be recorded verbatim")
			assert.NotZero(t, seededTTL, "the first heartbeat should seed a non-zero TTL from startup time")

			second := first.Add(time.Minute)
			hc.HandleHeartbeat(&ControllerHeartbeat{Component: tt.component, LastHeartBeat: second})

			assert.Equal(t, second, tt.alive(&hc.Status), "a later heartbeat should advance the timestamp")
			assert.Equal(t, seededTTL, tt.ttl(&hc.Status), "a later heartbeat should not re-seed the TTL")
		})
	}
}

// Test_SendHeartBeat checks the component id survives the channel, since that's what routes the beat
func Test_SendHeartBeat(t *testing.T) {
	for component, name := range HeartBeatCompNames {
		t.Run(name, func(t *testing.T) {
			channel := make(chan *ControllerHeartbeat, 1)
			before := time.Now()

			SendHeartBeat(channel, component)

			beat := <-channel
			assert.Equal(t, component, beat.Component, "the heartbeat should carry the component it was sent for")
			assert.False(t, beat.LastHeartBeat.Before(before), "the heartbeat should be stamped at send time")
		})
	}
}

// Test_RunSync pins down the contract every controller relies on: one beat before the sync and one
// after, whether or not the sync failed, with the sync's error handed back untouched
func Test_RunSync(t *testing.T) {
	tests := []struct {
		name    string
		syncErr error
	}{
		{name: "successful sync beats twice and returns nil", syncErr: nil},
		{name: "failed sync still beats twice and returns the error", syncErr: errors.New("ipset sync failed")},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			channel := make(chan *ControllerHeartbeat, 2)
			beatsBeforeSync := 0

			err := RunSync(channel, NetworkPolicyController, func() error {
				beatsBeforeSync = len(channel)
				return tt.syncErr
			})

			assert.Equal(t, tt.syncErr, err, "the sync's error should be returned unchanged")
			assert.Equal(t, 1, beatsBeforeSync, "exactly one beat should be sent before the sync runs")
			assert.Len(t, channel, 2, "a second beat should be sent after the sync regardless of outcome")
			for len(channel) > 0 {
				beat := <-channel
				assert.Equal(t, NetworkPolicyController, beat.Component,
					"every beat should be attributed to the component that ran the sync")
			}
		})
	}
}

// freeTCPPort asks the kernel for a free port on the given IP and releases it again. It reports false
// when the IP can't be bound at all, which is how a host without an IPv6 loopback shows up
func freeTCPPort(t *testing.T, ip string) (uint16, bool) {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", net.JoinHostPort(ip, "0"))
	if err != nil {
		return 0, false
	}
	defer func() { _ = ln.Close() }()
	return uint16(ln.Addr().(*net.TCPAddr).Port), true //nolint:gosec // port always fits in uint16
}

// Test_RunServerListensOnConfiguredAddress makes sure the health endpoint is actually reachable for
// every address form accepted by --health-addr, including bare and bracketed IPv6 addresses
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

			hc := newTestHealthController(t)
			// The helper has already copied the address and port out of the config, and RunServer
			// reads the address from the controller but the port check from the config, so set both
			hc.Config.HealthAddr, hc.HealthAddr = tt.addr, tt.addr
			hc.Config.HealthPort, hc.HealthPort = port, port

			stopCh := make(chan struct{})
			var wg sync.WaitGroup
			wg.Add(1)
			go hc.RunServer(stopCh, &wg)
			defer func() {
				close(stopCh)
				wg.Wait()
			}()

			url := "http://" + net.JoinHostPort(tt.listenIP, strconv.Itoa(int(port))) + "/healthz"
			client := &http.Client{Timeout: time.Second}
			require.EventuallyWithT(t, func(c *assert.CollectT) {
				req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
				require.NoError(c, err)
				resp, err := client.Do(req)
				require.NoError(c, err)
				_ = resp.Body.Close()
				assert.Equal(c, http.StatusOK, resp.StatusCode)
			}, 3*time.Second, 50*time.Millisecond, "health server never became reachable at %s", url)
		})
	}
}
