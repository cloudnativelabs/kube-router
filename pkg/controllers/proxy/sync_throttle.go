package proxy

import "time"

// syncThrottle spaces the syncs that service and endpoint changes request at least minInterval apart. A request that
// arrives after a quiet period runs at once, so a single change is applied without delay. Requests that arrive sooner
// are merged into one sync that runs when the interval is up. During a rollout, EndpointSlices change many times a
// second; without this, every IPVS service would be synced back to back for as long as the changes keep coming.
type syncThrottle struct {
	minInterval time.Duration
	lastSync    time.Time
	pending     bool
	pendingType int
	// due fires when a sync that was held back may run, it is nil while none is waiting
	due <-chan time.Time
	// after arms due, it is time.After outside of tests
	after func(time.Duration) <-chan time.Time
}

func newSyncThrottle(minInterval time.Duration) *syncThrottle {
	return &syncThrottle{minInterval: minInterval, after: time.After}
}

// request records a sync request. It returns true when the sync may run now; otherwise it arms due for when the
// interval is up.
func (st *syncThrottle) request(syncType int, now time.Time) bool {
	// A full sync does everything an IPVS sync does, so it wins when the two are merged
	if !st.pending || syncType == synctypeAll {
		st.pendingType = syncType
	}
	st.pending = true

	wait := st.minInterval - now.Sub(st.lastSync)
	if wait <= 0 {
		return true
	}
	if st.due == nil {
		st.due = st.after(wait)
	}
	return false
}

// take returns the pending sync type and records that a sync starts now. Callers only take a sync once request
// returned true or due fired, so one is always pending.
func (st *syncThrottle) take(now time.Time) int {
	// Every sync start restarts the interval, so a timer armed for the previous one must not fire
	st.due = nil
	st.pending = false
	st.lastSync = now
	return st.pendingType
}

// fullSyncStarted records that a periodic full sync starts now. It rebuilds everything from the informer caches, so it
// covers every request that is still pending.
func (st *syncThrottle) fullSyncStarted(now time.Time) {
	st.due = nil
	st.pending = false
	st.lastSync = now
}
