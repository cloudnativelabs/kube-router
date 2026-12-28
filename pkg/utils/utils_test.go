package utils

import (
	"context"
	"net"
	"testing"
)

// ipv6LoopbackAvailable reports whether this host can bind an IPv6 loopback
// listener. Without it, the IPv6 test cases below can't be exercised.
func ipv6LoopbackAvailable(t *testing.T) bool {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "[::1]:0")
	if err != nil {
		return false
	}
	_ = ln.Close()
	return true
}

func TestTCPAddressBindable(t *testing.T) {
	tests := []struct {
		name    string
		addr    string
		needsV6 bool
		wantErr bool
	}{
		{
			name: "IPv4 loopback is bindable",
			addr: "127.0.0.1",
		},
		{
			name: "empty address binds all interfaces",
			addr: "",
		},
		{
			// A bare IPv6 literal must be joined with net.JoinHostPort so that the
			// colons in the address are not confused with the host:port separator.
			name:    "IPv6 loopback is bindable",
			addr:    "::1",
			needsV6: true,
		},
		{
			// --health-addr / --metrics-addr have always accepted a bracketed IPv6
			// address, that must keep working.
			name:    "bracketed IPv6 loopback is bindable",
			addr:    "[::1]",
			needsV6: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.needsV6 && !ipv6LoopbackAvailable(t) {
				t.Skip("IPv6 loopback not available on this host")
			}

			// Port 0 lets the kernel pick a free ephemeral port so the test does
			// not collide with anything already listening on the host.
			err := TCPAddressBindable(tt.addr, 0)
			if (err != nil) != tt.wantErr {
				t.Errorf("TCPAddressBindable(%q, 0) error = %v, wantErr %v", tt.addr, err, tt.wantErr)
			}
		})
	}
}

func TestJoinHostPort(t *testing.T) {
	tests := []struct {
		name string
		addr string
		port uint16
		want string
	}{
		{name: "IPv4", addr: "127.0.0.1", port: 20244, want: "127.0.0.1:20244"},
		{name: "empty address", addr: "", port: 20244, want: ":20244"},
		{name: "bare IPv6", addr: "::1", port: 20244, want: "[::1]:20244"},
		{name: "bracketed IPv6", addr: "[::1]", port: 20244, want: "[::1]:20244"},
		{name: "bracketed full IPv6", addr: "[2001:db8::1]", port: 8080, want: "[2001:db8::1]:8080"},
		{name: "hostname", addr: "localhost", port: 8080, want: "localhost:8080"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := JoinHostPort(tt.addr, tt.port); got != tt.want {
				t.Errorf("JoinHostPort(%q, %d) = %q, want %q", tt.addr, tt.port, got, tt.want)
			}
		})
	}
}
