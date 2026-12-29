package proxy

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeTimers stands in for time.After: it records each wait and hands out a channel the test fires by hand
type fakeTimers struct {
	waits    []time.Duration
	channels []chan time.Time
}

func (ft *fakeTimers) after(d time.Duration) <-chan time.Time {
	ch := make(chan time.Time, 1)
	ft.waits = append(ft.waits, d)
	ft.channels = append(ft.channels, ch)
	return ch
}

// newTestThrottle returns a throttle with fake timers whose last sync started at start
func newTestThrottle(minInterval time.Duration, start time.Time) (*syncThrottle, *fakeTimers) {
	ft := &fakeTimers{}
	st := newSyncThrottle(minInterval)
	st.after = ft.after
	st.request(synctypeIpvs, start)
	st.take(start)
	return st, ft
}

func TestSyncThrottle(t *testing.T) {
	start := time.Unix(1700000000, 0)

	t.Run("first request runs at once", func(t *testing.T) {
		st := newSyncThrottle(time.Second)
		assert.True(t, st.request(synctypeIpvs, start))
		assert.Equal(t, synctypeIpvs, st.take(start))
	})

	t.Run("requests within the interval arm one timer for the rest of it and are merged", func(t *testing.T) {
		st, ft := newTestThrottle(time.Second, start)

		assert.False(t, st.request(synctypeIpvs, start.Add(300*time.Millisecond)))
		assert.False(t, st.request(synctypeIpvs, start.Add(600*time.Millisecond)))
		require.Equal(t, []time.Duration{700 * time.Millisecond}, ft.waits)
		assert.NotNil(t, st.due)

		assert.Equal(t, synctypeIpvs, st.take(start.Add(time.Second)))
		assert.Nil(t, st.due)
		assert.False(t, st.pending, "merged requests must run once")
	})

	t.Run("a full sync request wins over an ipvs sync request", func(t *testing.T) {
		st, _ := newTestThrottle(time.Second, start)
		st.request(synctypeIpvs, start)
		st.request(synctypeAll, start)
		st.request(synctypeIpvs, start)
		assert.Equal(t, synctypeAll, st.take(start.Add(time.Second)))
	})

	t.Run("requests after the interval run at once", func(t *testing.T) {
		st, ft := newTestThrottle(time.Second, start)
		assert.True(t, st.request(synctypeIpvs, start.Add(2*time.Second)))
		assert.Empty(t, ft.waits)
	})

	t.Run("a periodic full sync drops the armed timer and restarts the interval", func(t *testing.T) {
		st, ft := newTestThrottle(time.Second, start)
		st.request(synctypeIpvs, start.Add(200*time.Millisecond))
		require.NotNil(t, st.due)

		st.fullSyncStarted(start.Add(500 * time.Millisecond))
		assert.Nil(t, st.due, "the timer armed before the full sync must not fire early")
		assert.False(t, st.pending, "the full sync covers the pending request")

		assert.False(t, st.request(synctypeIpvs, start.Add(600*time.Millisecond)))
		assert.Equal(t, []time.Duration{800 * time.Millisecond, 900 * time.Millisecond}, ft.waits)
	})

	t.Run("a sync that runs at once drops a timer that is already due", func(t *testing.T) {
		st, ft := newTestThrottle(time.Second, start)
		st.request(synctypeIpvs, start.Add(200*time.Millisecond))
		require.Len(t, ft.channels, 1)
		// the timer fires, but the run loop picks up a new request first
		ft.channels[0] <- start.Add(time.Second)

		assert.True(t, st.request(synctypeIpvs, start.Add(time.Second)))
		st.take(start.Add(time.Second))
		assert.Nil(t, st.due, "the fired timer must not start a second sync right after this one")
	})

	t.Run("zero interval never waits", func(t *testing.T) {
		st, ft := newTestThrottle(0, start)
		for range 3 {
			assert.True(t, st.request(synctypeIpvs, start))
			st.take(start)
		}
		assert.Empty(t, ft.waits)
	})
}
