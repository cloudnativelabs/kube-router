package utils

import (
	"context"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

const maxListenTestTimeout = 5 * time.Second

type Listener interface {
	OnUpdate(instance any)
}

type ListenerFunc func(instance any)

func (f ListenerFunc) OnUpdate(instance any) {
	f(instance)
}

// Broadcaster holds the details of registered listeners
type Broadcaster struct {
	listenerLock sync.RWMutex
	listeners    []Listener
}

// Add lets to register a listener
func (b *Broadcaster) Add(listener Listener) {
	b.listenerLock.Lock()
	defer b.listenerLock.Unlock()
	b.listeners = append(b.listeners, listener)
}

// Notify notifies an update to registered listeners
func (b *Broadcaster) Notify(instance any) {
	b.listenerLock.RLock()
	listeners := b.listeners
	b.listenerLock.RUnlock()
	for _, listener := range listeners {
		go listener.OnUpdate(instance)
	}
}

// CloseCloserDisregardError it is a common need throughout kube-router's code base to need close a closer in defer
// statements, this allows an action like that to pass a linter as well as describe its intention well
func CloseCloserDisregardError(handler io.Closer) {
	_ = handler.Close()
}

// JoinHostPort builds a "host:port" listen address from a user supplied address and port. The address may be an
// IPv4 address, a bare IPv6 address (::1), an already bracketed IPv6 address ([::1]) or empty (all interfaces).
func JoinHostPort(addr string, port uint16) string {
	if strings.HasPrefix(addr, "[") && strings.HasSuffix(addr, "]") {
		addr = addr[1 : len(addr)-1]
	}
	return net.JoinHostPort(addr, strconv.Itoa(int(port)))
}

// TCPAddressBindable checks to see if an IP/port is bindable by attempting to open a listener then closing it
// returns nil if successful
func TCPAddressBindable(addr string, port uint16) error {
	ctx, cancel := context.WithTimeout(context.Background(), maxListenTestTimeout)
	defer cancel()
	endpoint := JoinHostPort(addr, port)
	lc := net.ListenConfig{}
	ln, err := lc.Listen(ctx, "tcp", endpoint)
	if err != nil {
		return fmt.Errorf("unable to open %s: %w", endpoint, err)
	}
	return ln.Close()
}

// ConvertMapKeysToSlice takes a map with a set of keys and then extracts the keys into a slice of the same length
func ConvertMapKeysToSlice[K comparable, V any](mapContainingKeys map[K]V) []K {
	keys := make([]K, 0, len(mapContainingKeys))

	for k := range mapContainingKeys {
		keys = append(keys, k)
	}

	return keys
}
