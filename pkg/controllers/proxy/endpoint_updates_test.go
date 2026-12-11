package proxy

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	v1core "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/cache"
)

var httpPort = []string{"http"}

func updatesService(name string) *v1core.Service {
	return &v1core.Service{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
		Spec: v1core.ServiceSpec{
			Type:       v1core.ServiceTypeClusterIP,
			ClusterIP:  "10.96.0.10",
			ClusterIPs: []string{"10.96.0.10"},
			Ports:      []v1core.ServicePort{{Name: "http", Port: 80, Protocol: v1core.ProtocolTCP}},
		},
	}
}

// readySlice returns an EndpointSlice of the Service svcName with one ready endpoint per address on an "http" port
func readySlice(name, svcName string, addresses ...string) *discoveryv1.EndpointSlice {
	return newTestEndpointSlice(name, svcName, true, httpPort, addresses...)
}

// setupUpdatesController returns a controller over the given objects, ready to take updates, with its maps built the
// way the first full sync builds them
func setupUpdatesController(t testing.TB, services []*v1core.Service,
	slices []*discoveryv1.EndpointSlice) *NetworkServicesController {
	t.Helper()
	nsc := newTestNSCWithEndpointSlices(t, slices...)
	svcIndexer := cache.NewIndexer(cache.MetaNamespaceKeyFunc, cache.Indexers{})
	for _, svc := range services {
		require.NoError(t, svcIndexer.Add(svc))
	}
	nsc.svcLister = svcIndexer
	nsc.syncChan = make(chan int, 2)
	nsc.readyForUpdates = true
	nsc.setServiceMap(nsc.buildServicesInfo())
	nsc.endpointsMap = nsc.buildEndpointSliceInfo()
	return nsc
}

// drainSyncRequests empties the sync channel and returns how many syncs were requested
func drainSyncRequests(nsc *NetworkServicesController) int {
	count := 0
	for {
		select {
		case <-nsc.syncChan:
			count++
		default:
			return count
		}
	}
}

// assertMatchesFullRebuild checks that the endpoints map the updates built equals rebuilding every Service
func assertMatchesFullRebuild(t *testing.T, nsc *NetworkServicesController) {
	t.Helper()
	assert.True(t, endpointsMapsEquivalent(nsc.buildEndpointSliceInfo(), nsc.endpointsMap),
		"rebuilding one service must give the same map as rebuilding all of them")
}

func TestOnEndpointsUpdateRebuildsOnlyChangedService(t *testing.T) {
	webSlice := readySlice("web-abc", "web", "10.244.0.1", "10.244.0.2")
	nsc := setupUpdatesController(t,
		[]*v1core.Service{updatesService("web"), updatesService("db")},
		[]*discoveryv1.EndpointSlice{webSlice, readySlice("db-abc", "db", "10.244.1.1")})

	webID := generateServiceID("default", "web", "http")
	dbID := generateServiceID("default", "db", "http")
	before := nsc.endpointsMap
	beforeDB := before[dbID]
	require.Len(t, before[webID], 2)
	require.Len(t, beforeDB, 1)

	t.Run("unchanged slice requests no sync", func(t *testing.T) {
		nsc.OnEndpointsUpdate(webSlice)
		assert.Equal(t, 0, drainSyncRequests(nsc))
		assert.Len(t, nsc.endpointsMap[webID], 2)
	})

	t.Run("added endpoint updates only that service", func(t *testing.T) {
		updated := readySlice("web-abc", "web", "10.244.0.1", "10.244.0.2", "10.244.0.3")
		require.NoError(t, nsc.epSliceLister.Update(updated))
		nsc.OnEndpointsUpdate(updated)

		assert.Equal(t, 1, drainSyncRequests(nsc))
		assert.Len(t, nsc.endpointsMap[webID], 3)
		assert.Equal(t, beforeDB, nsc.endpointsMap[dbID])
		assertMatchesFullRebuild(t, nsc)
		assert.Len(t, before[webID], 2, "the map the last sync used must not change in place")
	})

	t.Run("second slice of the same service is merged", func(t *testing.T) {
		second := readySlice("web-def", "web", "10.244.0.4")
		require.NoError(t, nsc.epSliceLister.Add(second))
		nsc.OnEndpointsUpdate(second)

		assert.Equal(t, 1, drainSyncRequests(nsc))
		assert.Len(t, nsc.endpointsMap[webID], 4)
		assertMatchesFullRebuild(t, nsc)
	})

	t.Run("deleted slices remove the service's endpoints", func(t *testing.T) {
		for _, name := range []string{"web-abc", "web-def"} {
			es := readySlice(name, "web")
			require.NoError(t, nsc.epSliceLister.Delete(es))
			nsc.OnEndpointsUpdate(es)
		}

		assert.Equal(t, 2, drainSyncRequests(nsc))
		assert.NotContains(t, nsc.endpointsMap, webID)
		assert.Equal(t, beforeDB, nsc.endpointsMap[dbID])
		assertMatchesFullRebuild(t, nsc)
	})
}

func TestOnEndpointsUpdateServiceNamePrefix(t *testing.T) {
	// "web" is a prefix of "web-admin", but their service IDs must not be confused
	nsc := setupUpdatesController(t,
		[]*v1core.Service{updatesService("web"), updatesService("web-admin")},
		[]*discoveryv1.EndpointSlice{
			readySlice("web-abc", "web", "10.244.0.1"),
			readySlice("web-admin-abc", "web-admin", "10.244.2.1"),
		})

	updated := readySlice("web-abc", "web", "10.244.0.1", "10.244.0.2")
	require.NoError(t, nsc.epSliceLister.Update(updated))
	nsc.OnEndpointsUpdate(updated)

	assert.Len(t, nsc.endpointsMap[generateServiceID("default", "web", "http")], 2)
	assert.Len(t, nsc.endpointsMap[generateServiceID("default", "web-admin", "http")], 1)
	assertMatchesFullRebuild(t, nsc)
}

func TestOnEndpointsUpdateSliceWithoutServiceLabel(t *testing.T) {
	// Slices without the service-name label are mapped to their Service by owner reference, and the index must
	// find them the same way or their endpoints would be dropped
	owned := func(addresses ...string) *discoveryv1.EndpointSlice {
		es := readySlice("web-owned", "", addresses...)
		es.Labels = nil
		es.OwnerReferences = []metav1.OwnerReference{{APIVersion: "v1", Kind: "Service", Name: "web"}}
		return es
	}
	nsc := setupUpdatesController(t,
		[]*v1core.Service{updatesService("web")},
		[]*discoveryv1.EndpointSlice{readySlice("web-abc", "web", "10.244.0.1"), owned("10.244.0.9")})

	webID := generateServiceID("default", "web", "http")
	require.Len(t, nsc.endpointsMap[webID], 2)

	updated := readySlice("web-abc", "web", "10.244.0.1", "10.244.0.2")
	require.NoError(t, nsc.epSliceLister.Update(updated))
	nsc.OnEndpointsUpdate(updated)
	assert.Len(t, nsc.endpointsMap[webID], 3)

	updatedOwned := owned("10.244.0.9", "10.244.0.10")
	require.NoError(t, nsc.epSliceLister.Update(updatedOwned))
	nsc.OnEndpointsUpdate(updatedOwned)
	assert.Len(t, nsc.endpointsMap[webID], 4)
	assertMatchesFullRebuild(t, nsc)
}

func TestEndpointSliceMovedToAnotherService(t *testing.T) {
	webSlice := readySlice("shared-abc", "web", "10.244.0.1")
	nsc := setupUpdatesController(t,
		[]*v1core.Service{updatesService("web"), updatesService("db")},
		[]*discoveryv1.EndpointSlice{webSlice})
	webID := generateServiceID("default", "web", "http")
	dbID := generateServiceID("default", "db", "http")
	require.Len(t, nsc.endpointsMap[webID], 1)

	moved := readySlice("shared-abc", "db", "10.244.0.1")
	require.NoError(t, nsc.epSliceLister.Update(moved))
	nsc.handleEndpointSliceUpdate(webSlice, moved)

	assert.NotContains(t, nsc.endpointsMap, webID, "the old service must lose the moved endpoints")
	assert.Len(t, nsc.endpointsMap[dbID], 1)
	assertMatchesFullRebuild(t, nsc)
}

// BenchmarkOnEndpointsUpdate measures one EndpointSlice event in a cluster shaped like a rollout benchmark: 200
// Services that each select the same 60 pods, so every pod change updates 200 slices
func BenchmarkOnEndpointsUpdate(b *testing.B) {
	const services = 200
	const endpointsPerService = 60

	addresses := make([]string, endpointsPerService)
	for i := range addresses {
		addresses[i] = fmt.Sprintf("10.244.%d.%d", i/250, i%250+1)
	}
	svcs := make([]*v1core.Service, services)
	slices := make([]*discoveryv1.EndpointSlice, services)
	// alternate between the full slice and one with an endpoint fewer, so every event is a real change
	shrunk := make([]*discoveryv1.EndpointSlice, services)
	for i := range svcs {
		name := fmt.Sprintf("svc-%d", i)
		svcs[i] = updatesService(name)
		slices[i] = readySlice(name+"-abc", name, addresses...)
		shrunk[i] = readySlice(name+"-abc", name, addresses[1:]...)
	}
	nsc := setupUpdatesController(b, svcs, slices)

	b.ReportAllocs()
	i := 0
	for b.Loop() {
		es := shrunk[i%services]
		if (i/services)%2 == 1 {
			es = slices[i%services]
		}
		if err := nsc.epSliceLister.Update(es); err != nil {
			b.Fatalf("failed to update EndpointSlice: %v", err)
		}
		nsc.OnEndpointsUpdate(es)
		drainSyncRequests(nsc)
		i++
	}
}
