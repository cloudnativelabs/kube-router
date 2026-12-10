package routing

import (
	"context"
	"net"
	"net/netip"
	"os"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/cloudnativelabs/kube-router/v2/pkg/bgp"
	"github.com/cloudnativelabs/kube-router/v2/pkg/k8s/indexers"
	"github.com/cloudnativelabs/kube-router/v2/pkg/utils"
	"github.com/google/go-cmp/cmp"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	v1core "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/tools/cache"

	gobgpapi "github.com/osrg/gobgp/v4/api"
	"github.com/osrg/gobgp/v4/pkg/apiutil"
	bgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"
	gobgp "github.com/osrg/gobgp/v4/pkg/server"
)

func Test_advertiseClusterIPs(t *testing.T) {
	testcases := []struct {
		name              string
		nrc               *NetworkRoutingController
		existingServices  []*v1core.Service
		existingEndpoints []*discoveryv1.EndpointSlice
		// the key is the subnet from the watch event
		watchEvents map[string]bool
	}{
		{
			"add bgp path for service with ClusterIP",
			&NetworkRoutingController{
				bgpServer: gobgp.NewBgpServer(),
				krNode: &utils.LocalKRNode{
					KRNode: utils.KRNode{
						PrimaryIP:     net.ParseIP(testNodeIPv4),
						NodeIPv4Addrs: map[v1core.NodeAddressType][]net.IP{v1core.NodeInternalIP: {net.ParseIP(testNodeIPv4)}},
					},
				},
			},
			[]*v1core.Service{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-1",
						Namespace: "default",
					},
					Spec: v1core.ServiceSpec{
						Type:                  ClusterIPST,
						ClusterIP:             "10.0.0.1",
						InternalTrafficPolicy: &testClusterIntTrafPol,
						ExternalTrafficPolicy: testClusterExtTrafPol,
					},
				},
			},
			[]*discoveryv1.EndpointSlice{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-1",
						Namespace: "default",
						Labels: map[string]string{
							"kubernetes.io/service-name": "svc-1",
						},
					},
					Endpoints: []discoveryv1.Endpoint{
						{
							Addresses: []string{testNodeIPv4},
						},
					},
				},
			},
			map[string]bool{
				"10.0.0.1/32": true,
			},
		},
		{
			"add bgp path for service with ClusterIP/NodePort/LoadBalancer",
			&NetworkRoutingController{
				bgpServer: gobgp.NewBgpServer(),
				krNode: &utils.LocalKRNode{
					KRNode: utils.KRNode{
						PrimaryIP:     net.ParseIP(testNodeIPv4),
						NodeIPv4Addrs: map[v1core.NodeAddressType][]net.IP{v1core.NodeInternalIP: {net.ParseIP(testNodeIPv4)}},
					},
				},
			},
			[]*v1core.Service{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-1",
						Namespace: "default",
					},
					Spec: v1core.ServiceSpec{
						Type:                  ClusterIPST,
						ClusterIP:             "10.0.0.1",
						InternalTrafficPolicy: &testClusterIntTrafPol,
						ExternalTrafficPolicy: testClusterExtTrafPol,
					},
				},
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-2",
						Namespace: "default",
					},
					Spec: v1core.ServiceSpec{
						Type:                  LoadBalancerST,
						ClusterIP:             "10.0.0.2",
						InternalTrafficPolicy: &testClusterIntTrafPol,
						ExternalTrafficPolicy: testClusterExtTrafPol,
					},
				},
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-3",
						Namespace: "default",
					},
					Spec: v1core.ServiceSpec{
						Type:                  NodePortST,
						ClusterIP:             "10.0.0.3",
						InternalTrafficPolicy: &testClusterIntTrafPol,
						ExternalTrafficPolicy: testClusterExtTrafPol,
					},
				},
			},
			[]*discoveryv1.EndpointSlice{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-1",
						Namespace: "default",
						Labels: map[string]string{
							"kubernetes.io/service-name": "svc-1",
						},
					},
					Endpoints: []discoveryv1.Endpoint{
						{
							Addresses: []string{testNodeIPv4},
						},
					},
				},
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-2",
						Namespace: "default",
						Labels: map[string]string{
							"kubernetes.io/service-name": "svc-2",
						},
					},
					Endpoints: []discoveryv1.Endpoint{
						{
							Addresses: []string{testNodeIPv4},
						},
					},
				},
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-3",
						Namespace: "default",
						Labels: map[string]string{
							"kubernetes.io/service-name": "svc-3",
						},
					},
					Endpoints: []discoveryv1.Endpoint{
						{
							Addresses: []string{testNodeIPv4},
						},
					},
				},
			},
			map[string]bool{
				"10.0.0.1/32": true,
				"10.0.0.2/32": true,
				"10.0.0.3/32": true,
			},
		},
		{
			"add bgp path for invalid service type",
			&NetworkRoutingController{
				bgpServer: gobgp.NewBgpServer(),
				krNode: &utils.LocalKRNode{
					KRNode: utils.KRNode{
						PrimaryIP:     net.ParseIP(testNodeIPv4),
						NodeIPv4Addrs: map[v1core.NodeAddressType][]net.IP{v1core.NodeInternalIP: {net.ParseIP(testNodeIPv4)}},
					},
				},
			},
			[]*v1core.Service{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-1",
						Namespace: "default",
					},
					Spec: v1core.ServiceSpec{
						Type:                  ClusterIPST,
						ClusterIP:             "10.0.0.1",
						InternalTrafficPolicy: &testClusterIntTrafPol,
						ExternalTrafficPolicy: testClusterExtTrafPol,
					},
				},
				{
					ObjectMeta: metav1.ObjectMeta{
						Name: "svc-2",
					},
					Spec: v1core.ServiceSpec{
						Type:                  "AnotherType",
						ClusterIP:             "10.0.0.2",
						InternalTrafficPolicy: &testClusterIntTrafPol,
						ExternalTrafficPolicy: testClusterExtTrafPol,
					},
				},
			},
			[]*discoveryv1.EndpointSlice{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-1",
						Namespace: "default",
						Labels: map[string]string{
							"kubernetes.io/service-name": "svc-1",
						},
					},
					Endpoints: []discoveryv1.Endpoint{
						{
							Addresses: []string{testNodeIPv4},
						},
					},
				},
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-2",
						Namespace: "default",
						Labels: map[string]string{
							"kubernetes.io/service-name": "svc-2",
						},
					},
					Endpoints: []discoveryv1.Endpoint{
						{
							Addresses: []string{testNodeIPv4},
						},
					},
				},
			},
			map[string]bool{
				"10.0.0.1/32": true,
			},
		},
		{
			"add bgp path for headless service",
			&NetworkRoutingController{
				bgpServer: gobgp.NewBgpServer(),
				krNode: &utils.LocalKRNode{
					KRNode: utils.KRNode{
						PrimaryIP:     net.ParseIP(testNodeIPv4),
						NodeIPv4Addrs: map[v1core.NodeAddressType][]net.IP{v1core.NodeInternalIP: {net.ParseIP(testNodeIPv4)}},
					},
				},
			},
			[]*v1core.Service{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-1",
						Namespace: "default",
					},
					Spec: v1core.ServiceSpec{
						Type:                  ClusterIPST,
						ClusterIP:             "10.0.0.1",
						InternalTrafficPolicy: &testClusterIntTrafPol,
						ExternalTrafficPolicy: testClusterExtTrafPol,
					},
				},
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-2",
						Namespace: "default",
					},
					Spec: v1core.ServiceSpec{
						Type:                  ClusterIPST,
						ClusterIP:             "None",
						InternalTrafficPolicy: &testClusterIntTrafPol,
						ExternalTrafficPolicy: testClusterExtTrafPol,
					},
				},
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-3",
						Namespace: "default",
					},
					Spec: v1core.ServiceSpec{
						Type:                  ClusterIPST,
						ClusterIP:             "",
						InternalTrafficPolicy: &testClusterIntTrafPol,
						ExternalTrafficPolicy: testClusterExtTrafPol,
					},
				},
			},
			[]*discoveryv1.EndpointSlice{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-1",
						Namespace: "default",
						Labels: map[string]string{
							"kubernetes.io/service-name": "svc-1",
						},
					},
					Endpoints: []discoveryv1.Endpoint{
						{
							Addresses: []string{testNodeIPv4},
						},
					},
				},
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-2",
						Namespace: "default",
						Labels: map[string]string{
							"kubernetes.io/service-name": "svc-2",
						},
					},
					Endpoints: []discoveryv1.Endpoint{
						{
							Addresses: []string{testNodeIPv4},
						},
					},
				},
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-3",
						Namespace: "default",
						Labels: map[string]string{
							"kubernetes.io/service-name": "svc-3",
						},
					},
					Endpoints: []discoveryv1.Endpoint{
						{
							Addresses: []string{testNodeIPv4},
						},
					},
				},
			},
			map[string]bool{
				"10.0.0.1/32": true,
			},
		},
	}

	for _, testcase := range testcases {
		t.Run(testcase.name, func(t *testing.T) {
			go testcase.nrc.bgpServer.Serve()
			global := &gobgpapi.Global{
				Asn:        1,
				RouterId:   testNodeIPv4,
				ListenPort: 10000,
			}
			err := testcase.nrc.bgpServer.StartBgp(context.Background(), &gobgpapi.StartBgpRequest{Global: global})
			if err != nil {
				t.Fatalf("failed to start BGP server: %v", err)
			}
			defer func() {
				if err = testcase.nrc.bgpServer.StopBgp(context.Background(), &gobgpapi.StopBgpRequest{}); err != nil {
					t.Fatalf("failed to stop BGP server : %s", err)
				}
			}()

			clientset := fake.NewSimpleClientset()
			startInformersForRoutes(t, testcase.nrc, clientset)

			err = createServices(clientset, testcase.existingServices)
			if err != nil {
				t.Fatalf("failed to create existing services: %v", err)
			}

			err = createEndpointSlices(clientset, testcase.existingEndpoints)
			if err != nil {
				t.Fatalf("failed to create existing endpoint slices: %v", err)
			}

			waitForListerWithTimeout(testcase.nrc.svcLister, time.Second*10, t)

			eventMu := sync.Mutex{}
			var events []*apiutil.Path
			err = testcase.nrc.bgpServer.WatchEvent(context.Background(), gobgp.WatchEventMessageCallbacks{
				OnBestPath: func(paths []*apiutil.Path, _ time.Time) {
					for _, p := range paths {
						// Check if path is IPv4 or IPv6 unicast
						if p.Family == bgppkt.RF_IPv4_UC || p.Family == bgppkt.RF_IPv6_UC {
							func() {
								defer eventMu.Unlock()
								eventMu.Lock()
								events = append(events, p)
							}()
						}
					}
				},
			}, gobgp.WatchBestPath(true))
			if err != nil {
				t.Fatalf("failed to register callback to mortor global routing table: %v", err)
			}
			// ClusterIPs
			testcase.nrc.advertiseClusterIP = true
			testcase.nrc.advertiseExternalIP = false
			testcase.nrc.advertiseLoadBalancerIP = false

			toAdvertise, toWithdraw, _ := testcase.nrc.getVIPs()
			require.NoError(t, testcase.nrc.advertiseVIPs(toAdvertise))
			require.NoError(t, testcase.nrc.withdrawVIPs(toWithdraw))

			timeoutCh := time.After(time.Second * 10)
			ticker := time.NewTicker(100 * time.Millisecond)
		L:
			for {
				select {
				case <-timeoutCh:
					t.Fatalf("timeout exceeded waiting for %d watch events, got %d", len(testcase.watchEvents), len(events))
				case <-ticker.C:
					stopLoop := func() bool {
						defer eventMu.Unlock()
						eventMu.Lock()
						return len(events) == len(testcase.watchEvents)
					}()
					if stopLoop {
						break L
					}
				}
			}

			defer eventMu.Unlock()
			eventMu.Lock()
			for _, path := range events {
				// apiutil.Path has the NLRI as a native BGP type directly
				ipPrefix, ok := path.Nlri.(*bgppkt.IPAddrPrefix)
				if !ok {
					t.Fatalf("Unexpected NLRI type: %T", path.Nlri)
				}
				advertisedPrefix := ipPrefix.Prefix.String()
				if _, ok := testcase.watchEvents[advertisedPrefix]; !ok {
					t.Errorf("got unexpected path: %v", advertisedPrefix)
				}
			}
		})
	}
}

func Test_advertiseExternalIPs(t *testing.T) {
	testcases := []struct {
		name              string
		nrc               *NetworkRoutingController
		existingServices  []*v1core.Service
		existingEndpoints []*discoveryv1.EndpointSlice
		// the key is the subnet from the watch event
		watchEvents map[string]bool
	}{
		{
			"add bgp path for service with external IPs",
			&NetworkRoutingController{
				bgpServer: gobgp.NewBgpServer(),
				krNode: &utils.LocalKRNode{
					KRNode: utils.KRNode{
						PrimaryIP:     net.ParseIP("10.0.0.1"),
						NodeIPv4Addrs: map[v1core.NodeAddressType][]net.IP{v1core.NodeInternalIP: {net.ParseIP(testNodeIPv4)}},
					},
				},
			},
			[]*v1core.Service{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-1",
						Namespace: "default",
					},
					Spec: v1core.ServiceSpec{
						Type:                  ClusterIPST,
						ClusterIP:             "10.0.0.1",
						ExternalIPs:           []string{"1.1.1.1", "2.2.2.2"},
						InternalTrafficPolicy: &testClusterIntTrafPol,
						ExternalTrafficPolicy: testClusterExtTrafPol,
					},
				},
			},
			[]*discoveryv1.EndpointSlice{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-1",
						Namespace: "default",
						Labels: map[string]string{
							"kubernetes.io/service-name": "svc-1",
						},
					},
					Endpoints: []discoveryv1.Endpoint{
						{
							Addresses: []string{testNodeIPv4},
						},
					},
				},
			},
			map[string]bool{
				"1.1.1.1/32": true,
				"2.2.2.2/32": true,
			},
		},
		{
			"add bgp path for services with external IPs of type ClusterIP/NodePort/LoadBalancer",
			&NetworkRoutingController{
				bgpServer: gobgp.NewBgpServer(),
				krNode: &utils.LocalKRNode{
					KRNode: utils.KRNode{
						PrimaryIP:     net.ParseIP(testNodeIPv4),
						NodeIPv4Addrs: map[v1core.NodeAddressType][]net.IP{v1core.NodeInternalIP: {net.ParseIP(testNodeIPv4)}},
					},
				},
			},
			[]*v1core.Service{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-1",
						Namespace: "default",
					},
					Spec: v1core.ServiceSpec{
						Type:                  ClusterIPST,
						ClusterIP:             "10.0.0.1",
						ExternalIPs:           []string{"1.1.1.1"},
						InternalTrafficPolicy: &testClusterIntTrafPol,
						ExternalTrafficPolicy: testClusterExtTrafPol,
					},
				},
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-2",
						Namespace: "default",
					},
					Spec: v1core.ServiceSpec{
						Type:                  LoadBalancerST,
						ClusterIP:             "10.0.0.2",
						ExternalIPs:           []string{"2.2.2.2"},
						InternalTrafficPolicy: &testClusterIntTrafPol,
						ExternalTrafficPolicy: testClusterExtTrafPol,
					},
				},
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-3",
						Namespace: "default",
					},
					Spec: v1core.ServiceSpec{
						Type:                  NodePortST,
						ClusterIP:             "10.0.0.3",
						ExternalIPs:           []string{"3.3.3.3", "4.4.4.4"},
						InternalTrafficPolicy: &testClusterIntTrafPol,
						ExternalTrafficPolicy: testClusterExtTrafPol,
					},
				},
			},
			[]*discoveryv1.EndpointSlice{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-1",
						Namespace: "default",
						Labels: map[string]string{
							"kubernetes.io/service-name": "svc-1",
						},
					},
					Endpoints: []discoveryv1.Endpoint{
						{
							Addresses: []string{testNodeIPv4},
						},
					},
				},
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-2",
						Namespace: "default",
						Labels: map[string]string{
							"kubernetes.io/service-name": "svc-2",
						},
					},
					Endpoints: []discoveryv1.Endpoint{
						{
							Addresses: []string{testNodeIPv4},
						},
					},
				},
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-3",
						Namespace: "default",
						Labels: map[string]string{
							"kubernetes.io/service-name": "svc-3",
						},
					},
					Endpoints: []discoveryv1.Endpoint{
						{
							Addresses: []string{testNodeIPv4},
						},
					},
				},
			},
			map[string]bool{
				"1.1.1.1/32": true,
				"2.2.2.2/32": true,
				"3.3.3.3/32": true,
				"4.4.4.4/32": true,
			},
		},
		{
			"add bgp path for invalid service type",
			&NetworkRoutingController{
				bgpServer: gobgp.NewBgpServer(),
				krNode: &utils.LocalKRNode{
					KRNode: utils.KRNode{
						PrimaryIP:     net.ParseIP(testNodeIPv4),
						NodeIPv4Addrs: map[v1core.NodeAddressType][]net.IP{v1core.NodeInternalIP: {net.ParseIP(testNodeIPv4)}},
					},
				},
			},
			[]*v1core.Service{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-1",
						Namespace: "default",
					},
					Spec: v1core.ServiceSpec{
						Type:                  ClusterIPST,
						ClusterIP:             "10.0.0.1",
						ExternalIPs:           []string{"1.1.1.1"},
						InternalTrafficPolicy: &testClusterIntTrafPol,
						ExternalTrafficPolicy: testClusterExtTrafPol,
					},
				},
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-2",
						Namespace: "default",
					},
					Spec: v1core.ServiceSpec{
						Type:                  "AnotherType",
						ClusterIP:             "10.0.0.2",
						ExternalIPs:           []string{"2.2.2.2"},
						InternalTrafficPolicy: &testClusterIntTrafPol,
						ExternalTrafficPolicy: testClusterExtTrafPol,
					},
				},
			},
			[]*discoveryv1.EndpointSlice{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-1",
						Namespace: "default",
						Labels: map[string]string{
							"kubernetes.io/service-name": "svc-1",
						},
					},
					Endpoints: []discoveryv1.Endpoint{
						{
							Addresses: []string{testNodeIPv4},
						},
					},
				},
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-2",
						Namespace: "default",
						Labels: map[string]string{
							"kubernetes.io/service-name": "svc-2",
						},
					},
					Endpoints: []discoveryv1.Endpoint{
						{
							Addresses: []string{testNodeIPv4},
						},
					},
				},
			},
			map[string]bool{
				"1.1.1.1/32": true,
			},
		},
		{
			"add bgp path for headless service",
			&NetworkRoutingController{
				bgpServer: gobgp.NewBgpServer(),
				krNode: &utils.LocalKRNode{
					KRNode: utils.KRNode{
						PrimaryIP:     net.ParseIP(testNodeIPv4),
						NodeIPv4Addrs: map[v1core.NodeAddressType][]net.IP{v1core.NodeInternalIP: {net.ParseIP(testNodeIPv4)}},
					},
				},
			},
			[]*v1core.Service{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-1",
						Namespace: "default",
					},
					Spec: v1core.ServiceSpec{
						Type:                  ClusterIPST,
						ClusterIP:             "10.0.0.1",
						ExternalIPs:           []string{"1.1.1.1"},
						InternalTrafficPolicy: &testClusterIntTrafPol,
						ExternalTrafficPolicy: testClusterExtTrafPol,
					},
				},
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-2",
						Namespace: "default",
					},
					Spec: v1core.ServiceSpec{
						Type:                  ClusterIPST,
						ClusterIP:             "None",
						ExternalIPs:           []string{"2.2.2.2"},
						InternalTrafficPolicy: &testClusterIntTrafPol,
						ExternalTrafficPolicy: testClusterExtTrafPol,
					},
				},
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-3",
						Namespace: "default",
					},
					Spec: v1core.ServiceSpec{
						Type:                  ClusterIPST,
						ClusterIP:             "",
						ExternalIPs:           []string{"3.3.3.3"},
						InternalTrafficPolicy: &testClusterIntTrafPol,
						ExternalTrafficPolicy: testClusterExtTrafPol,
					},
				},
			},
			[]*discoveryv1.EndpointSlice{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-1",
						Namespace: "default",
						Labels: map[string]string{
							"kubernetes.io/service-name": "svc-1",
						},
					},
					Endpoints: []discoveryv1.Endpoint{
						{
							Addresses: []string{testNodeIPv4},
						},
					},
				},
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-2",
						Namespace: "default",
						Labels: map[string]string{
							"kubernetes.io/service-name": "svc-2",
						},
					},
					Endpoints: []discoveryv1.Endpoint{
						{
							Addresses: []string{testNodeIPv4},
						},
					},
				},
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-3",
						Namespace: "default",
						Labels: map[string]string{
							"kubernetes.io/service-name": "svc-3",
						},
					},
					Endpoints: []discoveryv1.Endpoint{
						{
							Addresses: []string{testNodeIPv4},
						},
					},
				},
			},
			map[string]bool{
				"1.1.1.1/32": true,
			},
		},
		{
			"skip bgp path to loadbalancerIP for service without LoadBalancer IP",
			&NetworkRoutingController{
				bgpServer: gobgp.NewBgpServer(),
				krNode: &utils.LocalKRNode{
					KRNode: utils.KRNode{
						PrimaryIP:     net.ParseIP(testNodeIPv4),
						NodeIPv4Addrs: map[v1core.NodeAddressType][]net.IP{v1core.NodeInternalIP: {net.ParseIP(testNodeIPv4)}},
					},
				},
			},
			[]*v1core.Service{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-1",
						Namespace: "default",
					},
					Spec: v1core.ServiceSpec{
						Type:                  LoadBalancerST,
						ClusterIP:             "10.0.0.1",
						InternalTrafficPolicy: &testClusterIntTrafPol,
						ExternalTrafficPolicy: testClusterExtTrafPol,
					},
					Status: v1core.ServiceStatus{
						LoadBalancer: v1core.LoadBalancerStatus{
							Ingress: []v1core.LoadBalancerIngress{
								{
									Hostname: "foo-bar.zone.elb.example.com",
								},
							},
						},
					},
				},
			},
			[]*discoveryv1.EndpointSlice{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-1",
						Namespace: "default",
						Labels: map[string]string{
							"kubernetes.io/service-name": "svc-1",
						},
					},
					Endpoints: []discoveryv1.Endpoint{
						{
							Addresses: []string{testNodeIPv4},
						},
					},
				},
			},
			map[string]bool{},
		},
		{
			"add bgp path to loadbalancerIP for service with LoadBalancer IP",
			&NetworkRoutingController{
				bgpServer: gobgp.NewBgpServer(),
				krNode: &utils.LocalKRNode{
					KRNode: utils.KRNode{
						PrimaryIP:     net.ParseIP(testNodeIPv4),
						NodeIPv4Addrs: map[v1core.NodeAddressType][]net.IP{v1core.NodeInternalIP: {net.ParseIP(testNodeIPv4)}},
					},
				},
			},
			[]*v1core.Service{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-1",
						Namespace: "default",
					},
					Spec: v1core.ServiceSpec{
						Type:                  LoadBalancerST,
						ClusterIP:             "10.0.0.1",
						InternalTrafficPolicy: &testClusterIntTrafPol,
						ExternalTrafficPolicy: testClusterExtTrafPol,
					},
					Status: v1core.ServiceStatus{
						LoadBalancer: v1core.LoadBalancerStatus{
							Ingress: []v1core.LoadBalancerIngress{
								{
									IP: "10.0.255.1",
								},
								{
									IP: "10.0.255.2",
								},
							},
						},
					},
				},
			},
			[]*discoveryv1.EndpointSlice{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-1",
						Namespace: "default",
						Labels: map[string]string{
							"kubernetes.io/service-name": "svc-1",
						},
					},
					Endpoints: []discoveryv1.Endpoint{
						{
							Addresses: []string{testNodeIPv4},
						},
					},
				},
			},
			map[string]bool{
				"10.0.255.1/32": true,
				"10.0.255.2/32": true,
			},
		},
		{
			"no bgp path to nil loadbalancerIPs for service with LoadBalancer",
			&NetworkRoutingController{
				bgpServer: gobgp.NewBgpServer(),
				krNode: &utils.LocalKRNode{
					KRNode: utils.KRNode{
						PrimaryIP:     net.ParseIP(testNodeIPv4),
						NodeIPv4Addrs: map[v1core.NodeAddressType][]net.IP{v1core.NodeInternalIP: {net.ParseIP(testNodeIPv4)}},
					},
				},
			},
			[]*v1core.Service{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-1",
						Namespace: "default",
					},
					Spec: v1core.ServiceSpec{
						Type:                  LoadBalancerST,
						ClusterIP:             "10.0.0.1",
						InternalTrafficPolicy: &testClusterIntTrafPol,
						ExternalTrafficPolicy: testClusterExtTrafPol,
					},
					Status: v1core.ServiceStatus{
						LoadBalancer: v1core.LoadBalancerStatus{
							Ingress: []v1core.LoadBalancerIngress{},
						},
					},
				},
			},
			[]*discoveryv1.EndpointSlice{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-1",
						Namespace: "default",
						Labels: map[string]string{
							"kubernetes.io/service-name": "svc-1",
						},
					},
					Endpoints: []discoveryv1.Endpoint{
						{
							Addresses: []string{testNodeIPv4},
						},
					},
				},
			},
			map[string]bool{},
		},
		{
			"no bgp path to loadbalancerIPs for service with LoadBalancer and skiplbips annotation",
			&NetworkRoutingController{
				bgpServer: gobgp.NewBgpServer(),
				krNode: &utils.LocalKRNode{
					KRNode: utils.KRNode{
						PrimaryIP:     net.ParseIP(testNodeIPv4),
						NodeIPv4Addrs: map[v1core.NodeAddressType][]net.IP{v1core.NodeInternalIP: {net.ParseIP(testNodeIPv4)}},
					},
				},
			},
			[]*v1core.Service{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-1",
						Namespace: "default",
						Annotations: map[string]string{
							svcSkipLbIpsAnnotation: "true",
						},
					},
					Spec: v1core.ServiceSpec{
						Type:                  LoadBalancerST,
						ClusterIP:             "10.0.0.1",
						InternalTrafficPolicy: &testClusterIntTrafPol,
						ExternalTrafficPolicy: testClusterExtTrafPol,
					},
					Status: v1core.ServiceStatus{
						LoadBalancer: v1core.LoadBalancerStatus{
							Ingress: []v1core.LoadBalancerIngress{
								{
									IP: "10.0.255.1",
								},
								{
									IP: "10.0.255.2",
								},
							},
						},
					},
				},
			},
			[]*discoveryv1.EndpointSlice{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-1",
						Namespace: "default",
						Labels: map[string]string{
							"kubernetes.io/service-name": "svc-1",
						},
					},
					Endpoints: []discoveryv1.Endpoint{
						{
							Addresses: []string{testNodeIPv4},
						},
					},
				},
			},
			map[string]bool{},
		},
	}

	for _, testcase := range testcases {
		t.Run(testcase.name, func(t *testing.T) {
			go testcase.nrc.bgpServer.Serve()
			global := &gobgpapi.Global{
				Asn:        1,
				RouterId:   testNodeIPv4,
				ListenPort: 10000,
			}
			err := testcase.nrc.bgpServer.StartBgp(context.Background(), &gobgpapi.StartBgpRequest{Global: global})
			if err != nil {
				t.Fatalf("failed to start BGP server: %v", err)
			}
			defer func() {
				if err := testcase.nrc.bgpServer.StopBgp(context.Background(), &gobgpapi.StopBgpRequest{}); err != nil {
					t.Fatalf("failed to stop BGP server : %s", err)
				}
			}()

			var events []*apiutil.Path
			eventMu := sync.Mutex{}
			err = testcase.nrc.bgpServer.WatchEvent(context.Background(), gobgp.WatchEventMessageCallbacks{
				OnBestPath: func(paths []*apiutil.Path, _ time.Time) {
					for _, p := range paths {
						if p.Family == bgppkt.RF_IPv4_UC || p.Family == bgppkt.RF_IPv6_UC {
							func() {
								defer eventMu.Unlock()
								eventMu.Lock()
								events = append(events, p)
							}()
						}
					}
				},
			}, gobgp.WatchBestPath(true))
			if err != nil {
				t.Fatalf("failed to register callback to mortor global routing table: %v", err)
			}
			clientset := fake.NewSimpleClientset()
			startInformersForRoutes(t, testcase.nrc, clientset)

			err = createServices(clientset, testcase.existingServices)
			if err != nil {
				t.Fatalf("failed to create existing services: %v", err)
			}

			err = createEndpointSlices(clientset, testcase.existingEndpoints)
			if err != nil {
				t.Fatalf("failed to create existing endpoint slices: %v", err)
			}

			waitForListerWithTimeout(testcase.nrc.svcLister, time.Second*10, t)

			// ExternalIPs
			testcase.nrc.advertiseClusterIP = false
			testcase.nrc.advertiseExternalIP = true
			testcase.nrc.advertiseLoadBalancerIP = true

			toAdvertise, toWithdraw, _ := testcase.nrc.getVIPs()
			require.NoError(t, testcase.nrc.advertiseVIPs(toAdvertise))
			require.NoError(t, testcase.nrc.withdrawVIPs(toWithdraw))
			timeoutCh := time.After(time.Second * 10)
			ticker := time.NewTicker(500 * time.Millisecond)

		L:
			for {
				select {
				case <-timeoutCh:
					t.Fatalf("timeout exceeded waiting for %d watch events, got %d", len(testcase.watchEvents), len(events))
				case <-ticker.C:
					stopLoop := func() bool {
						defer eventMu.Unlock()
						eventMu.Lock()
						return len(events) == len(testcase.watchEvents)
					}()
					if stopLoop {
						break L
					}
				}
			}

			defer eventMu.Unlock()
			eventMu.Lock()
			for _, path := range events {
				// apiutil.Path has the NLRI as a native BGP type directly
				ipPrefix, ok := path.Nlri.(*bgppkt.IPAddrPrefix)
				if !ok {
					t.Fatalf("Unexpected NLRI type: %T", path.Nlri)
				}
				advertisedPrefix := ipPrefix.Prefix.String()
				if _, ok := testcase.watchEvents[advertisedPrefix]; !ok {
					t.Errorf("got unexpected path: %v", advertisedPrefix)
				}
			}
		})
	}
}

func Test_advertiseAnnotationOptOut(t *testing.T) {
	testcases := []struct {
		name              string
		nrc               *NetworkRoutingController
		existingServices  []*v1core.Service
		existingEndpoints []*discoveryv1.EndpointSlice
		// the key is the subnet from the watch event
		watchEvents map[string]bool
	}{
		{
			"add bgp paths for all service IPs",
			&NetworkRoutingController{
				bgpServer: gobgp.NewBgpServer(),
				krNode: &utils.LocalKRNode{
					KRNode: utils.KRNode{
						PrimaryIP:     net.ParseIP(testNodeIPv4),
						NodeIPv4Addrs: map[v1core.NodeAddressType][]net.IP{v1core.NodeInternalIP: {net.ParseIP(testNodeIPv4)}},
					},
				},
			},
			[]*v1core.Service{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-1",
						Namespace: "default",
					},
					Spec: v1core.ServiceSpec{
						Type:                  ClusterIPST,
						ClusterIP:             "10.0.0.1",
						ExternalIPs:           []string{"1.1.1.1"},
						InternalTrafficPolicy: &testClusterIntTrafPol,
						ExternalTrafficPolicy: testClusterExtTrafPol,
					},
				},
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-2",
						Namespace: "default",
					},
					Spec: v1core.ServiceSpec{
						Type:                  NodePortST,
						ClusterIP:             "10.0.0.2",
						ExternalIPs:           []string{"2.2.2.2", "3.3.3.3"},
						InternalTrafficPolicy: &testClusterIntTrafPol,
						ExternalTrafficPolicy: testClusterExtTrafPol,
					},
				},
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-3",
						Namespace: "default",
					},
					Spec: v1core.ServiceSpec{
						Type:                  LoadBalancerST,
						ClusterIP:             "10.0.0.3",
						ExternalIPs:           []string{"4.4.4.4"},
						InternalTrafficPolicy: &testClusterIntTrafPol,
						ExternalTrafficPolicy: testClusterExtTrafPol,
					},
					Status: v1core.ServiceStatus{
						LoadBalancer: v1core.LoadBalancerStatus{
							Ingress: []v1core.LoadBalancerIngress{
								{
									IP: "10.0.255.1",
								},
								{
									IP: "10.0.255.2",
								},
							},
						},
					},
				},
			},
			[]*discoveryv1.EndpointSlice{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-1",
						Namespace: "default",
						Labels: map[string]string{
							"kubernetes.io/service-name": "svc-1",
						},
					},
					Endpoints: []discoveryv1.Endpoint{
						{
							Addresses: []string{testNodeIPv4},
						},
					},
				},
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-2",
						Namespace: "default",
						Labels: map[string]string{
							"kubernetes.io/service-name": "svc-2",
						},
					},
					Endpoints: []discoveryv1.Endpoint{
						{
							Addresses: []string{testNodeIPv4},
						},
					},
				},
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-3",
						Namespace: "default",
						Labels: map[string]string{
							"kubernetes.io/service-name": "svc-3",
						},
					},
					Endpoints: []discoveryv1.Endpoint{
						{
							Addresses: []string{testNodeIPv4},
						},
					},
				},
			},
			map[string]bool{
				"10.0.0.1/32":   true,
				"10.0.0.2/32":   true,
				"10.0.0.3/32":   true,
				"1.1.1.1/32":    true,
				"2.2.2.2/32":    true,
				"3.3.3.3/32":    true,
				"4.4.4.4/32":    true,
				"10.0.255.1/32": true,
				"10.0.255.2/32": true,
			},
		},
		{
			"opt out to advertise any IPs via annotations",
			&NetworkRoutingController{
				bgpServer: gobgp.NewBgpServer(),
				krNode: &utils.LocalKRNode{
					KRNode: utils.KRNode{
						PrimaryIP:     net.ParseIP(testNodeIPv4),
						NodeIPv4Addrs: map[v1core.NodeAddressType][]net.IP{v1core.NodeInternalIP: {net.ParseIP(testNodeIPv4)}},
					},
				},
			},
			[]*v1core.Service{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-1",
						Namespace: "default",
						Annotations: map[string]string{
							svcAdvertiseClusterAnnotation:      "false",
							svcAdvertiseExternalAnnotation:     "false",
							svcAdvertiseLoadBalancerAnnotation: "false",
						},
					},
					Spec: v1core.ServiceSpec{
						Type:                  LoadBalancerST,
						ClusterIP:             "10.0.0.1",
						ExternalIPs:           []string{"1.1.1.1", "2.2.2.2"},
						InternalTrafficPolicy: &testClusterIntTrafPol,
						ExternalTrafficPolicy: testClusterExtTrafPol,
					},
					Status: v1core.ServiceStatus{
						LoadBalancer: v1core.LoadBalancerStatus{
							Ingress: []v1core.LoadBalancerIngress{
								{
									IP: "10.0.255.1",
								},
								{
									IP: "10.0.255.2",
								},
							},
						},
					},
				},
			},
			[]*discoveryv1.EndpointSlice{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-1",
						Namespace: "default",
						Labels: map[string]string{
							"kubernetes.io/service-name": "svc-1",
						},
					},
					Endpoints: []discoveryv1.Endpoint{
						{
							Addresses: []string{testNodeIPv4},
						},
					},
				},
			},
			map[string]bool{},
		},
	}

	for _, testcase := range testcases {
		t.Run(testcase.name, func(t *testing.T) {
			go testcase.nrc.bgpServer.Serve()
			global := &gobgpapi.Global{
				Asn:        1,
				RouterId:   "10.0.0.0",
				ListenPort: 10000,
			}
			err := testcase.nrc.bgpServer.StartBgp(context.Background(), &gobgpapi.StartBgpRequest{Global: global})
			if err != nil {
				t.Fatalf("failed to start BGP server: %v", err)
			}
			defer func() {
				if err := testcase.nrc.bgpServer.StopBgp(context.Background(), &gobgpapi.StopBgpRequest{}); err != nil {
					t.Fatalf("failed to stop BGP server : %s", err)
				}
			}()

			var events []*apiutil.Path
			eventMu := sync.Mutex{}
			err = testcase.nrc.bgpServer.WatchEvent(context.Background(), gobgp.WatchEventMessageCallbacks{
				OnBestPath: func(paths []*apiutil.Path, _ time.Time) {
					for _, p := range paths {
						if p.Family == bgppkt.RF_IPv4_UC || p.Family == bgppkt.RF_IPv6_UC {
							func() {
								defer eventMu.Unlock()
								eventMu.Lock()
								events = append(events, p)
							}()
						}
					}
				},
			}, gobgp.WatchBestPath(true))
			if err != nil {
				t.Fatalf("failed to register callback to mortor global routing table: %v", err)
			}

			clientset := fake.NewSimpleClientset()
			startInformersForRoutes(t, testcase.nrc, clientset)

			err = createServices(clientset, testcase.existingServices)
			if err != nil {
				t.Fatalf("failed to create existing services: %v", err)
			}

			err = createEndpointSlices(clientset, testcase.existingEndpoints)
			if err != nil {
				t.Fatalf("failed to create existing endpoints: %v", err)
			}

			waitForListerWithTimeout(testcase.nrc.svcLister, time.Second*10, t)

			// By default advertise all IPs
			testcase.nrc.advertiseClusterIP = true
			testcase.nrc.advertiseExternalIP = true
			testcase.nrc.advertiseLoadBalancerIP = true

			toAdvertise, toWithdraw, _ := testcase.nrc.getVIPs()
			require.NoError(t, testcase.nrc.advertiseVIPs(toAdvertise))
			require.NoError(t, testcase.nrc.withdrawVIPs(toWithdraw))
			timeoutCh := time.After(time.Second * 10)
			ticker := time.NewTicker(100 * time.Millisecond)

		L:
			for {
				select {
				case <-timeoutCh:
					t.Fatalf("timeout exceeded waiting for %d watch events, got %d", len(testcase.watchEvents), len(events))
				case <-ticker.C:
					stopLoop := func() bool {
						defer eventMu.Unlock()
						eventMu.Lock()
						return len(events) == len(testcase.watchEvents)
					}()
					if stopLoop {
						break L
					}
				}
			}

			defer eventMu.Unlock()
			eventMu.Lock()
			for _, path := range events {
				// apiutil.Path has the NLRI as a native BGP type directly
				ipPrefix, ok := path.Nlri.(*bgppkt.IPAddrPrefix)
				if !ok {
					t.Fatalf("Unexpected NLRI type: %T", path.Nlri)
				}
				advertisedPrefix := ipPrefix.Prefix.String()
				if _, ok := testcase.watchEvents[advertisedPrefix]; !ok {
					t.Errorf("got unexpected path: %v", advertisedPrefix)
				}
			}
		})
	}
}

func Test_advertiseAnnotationOptIn(t *testing.T) {
	testcases := []struct {
		name              string
		nrc               *NetworkRoutingController
		existingServices  []*v1core.Service
		existingEndpoints []*discoveryv1.EndpointSlice
		// the key is the subnet from the watch event
		watchEvents map[string]bool
	}{
		{
			"no bgp paths for any service IPs",
			&NetworkRoutingController{
				bgpServer: gobgp.NewBgpServer(),
				krNode: &utils.LocalKRNode{
					KRNode: utils.KRNode{
						PrimaryIP:     net.ParseIP(testNodeIPv4),
						NodeIPv4Addrs: map[v1core.NodeAddressType][]net.IP{v1core.NodeInternalIP: {net.ParseIP(testNodeIPv4)}},
					},
				},
			},
			[]*v1core.Service{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-1",
						Namespace: "default",
					},
					Spec: v1core.ServiceSpec{
						Type:                  ClusterIPST,
						ClusterIP:             "10.0.0.1",
						ExternalIPs:           []string{"1.1.1.1"},
						InternalTrafficPolicy: &testClusterIntTrafPol,
						ExternalTrafficPolicy: testClusterExtTrafPol,
					},
				},
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-2",
						Namespace: "default",
					},
					Spec: v1core.ServiceSpec{
						Type:                  NodePortST,
						ClusterIP:             "10.0.0.2",
						ExternalIPs:           []string{"2.2.2.2", "3.3.3.3"},
						InternalTrafficPolicy: &testClusterIntTrafPol,
						ExternalTrafficPolicy: testClusterExtTrafPol,
					},
				},
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-3",
						Namespace: "default",
					},
					Spec: v1core.ServiceSpec{
						Type:      LoadBalancerST,
						ClusterIP: "10.0.0.3",
						// ignored since LoadBalancer services don't
						// advertise external IPs.
						ExternalIPs:           []string{"4.4.4.4"},
						InternalTrafficPolicy: &testClusterIntTrafPol,
						ExternalTrafficPolicy: testClusterExtTrafPol,
					},
					Status: v1core.ServiceStatus{
						LoadBalancer: v1core.LoadBalancerStatus{
							Ingress: []v1core.LoadBalancerIngress{
								{
									IP: "10.0.255.1",
								},
								{
									IP: "10.0.255.2",
								},
							},
						},
					},
				},
			},
			[]*discoveryv1.EndpointSlice{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-1",
						Namespace: "default",
						Labels: map[string]string{
							"kubernetes.io/service-name": "svc-1",
						},
					},
					Endpoints: []discoveryv1.Endpoint{
						{
							Addresses: []string{testNodeIPv4},
						},
					},
				},
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-2",
						Namespace: "default",
						Labels: map[string]string{
							"kubernetes.io/service-name": "svc-2",
						},
					},
					Endpoints: []discoveryv1.Endpoint{
						{
							Addresses: []string{testNodeIPv4},
						},
					},
				},
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-3",
						Namespace: "default",
						Labels: map[string]string{
							"kubernetes.io/service-name": "svc-3",
						},
					},
					Endpoints: []discoveryv1.Endpoint{
						{
							Addresses: []string{testNodeIPv4},
						},
					},
				},
			},
			map[string]bool{},
		},
		{
			"opt in to advertise all IPs via annotations",
			&NetworkRoutingController{
				bgpServer: gobgp.NewBgpServer(),
				krNode: &utils.LocalKRNode{
					KRNode: utils.KRNode{
						PrimaryIP:     net.ParseIP(testNodeIPv4),
						NodeIPv4Addrs: map[v1core.NodeAddressType][]net.IP{v1core.NodeInternalIP: {net.ParseIP(testNodeIPv4)}},
					},
				},
			},
			[]*v1core.Service{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-1",
						Namespace: "default",
						Annotations: map[string]string{
							svcAdvertiseClusterAnnotation:      "true",
							svcAdvertiseExternalAnnotation:     "true",
							svcAdvertiseLoadBalancerAnnotation: "true",
						},
					},
					Spec: v1core.ServiceSpec{
						Type:                  ClusterIPST,
						ClusterIP:             "10.0.0.1",
						ExternalIPs:           []string{"1.1.1.1"},
						InternalTrafficPolicy: &testClusterIntTrafPol,
						ExternalTrafficPolicy: testClusterExtTrafPol,
					},
				},
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-2",
						Namespace: "default",
						Annotations: map[string]string{
							svcAdvertiseClusterAnnotation:      "true",
							svcAdvertiseExternalAnnotation:     "true",
							svcAdvertiseLoadBalancerAnnotation: "true",
						},
					},
					Spec: v1core.ServiceSpec{
						Type:                  NodePortST,
						ClusterIP:             "10.0.0.2",
						ExternalIPs:           []string{"2.2.2.2", "3.3.3.3"},
						InternalTrafficPolicy: &testClusterIntTrafPol,
						ExternalTrafficPolicy: testClusterExtTrafPol,
					},
				},
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-3",
						Namespace: "default",
						Annotations: map[string]string{
							svcAdvertiseClusterAnnotation:      "true",
							svcAdvertiseExternalAnnotation:     "true",
							svcAdvertiseLoadBalancerAnnotation: "true",
						},
					},
					Spec: v1core.ServiceSpec{
						Type:                  LoadBalancerST,
						ClusterIP:             "10.0.0.3",
						ExternalIPs:           []string{"4.4.4.4"},
						InternalTrafficPolicy: &testClusterIntTrafPol,
						ExternalTrafficPolicy: testClusterExtTrafPol,
					},
					Status: v1core.ServiceStatus{
						LoadBalancer: v1core.LoadBalancerStatus{
							Ingress: []v1core.LoadBalancerIngress{
								{
									IP: "10.0.255.1",
								},
								{
									IP: "10.0.255.2",
								},
							},
						},
					},
				},
			},
			[]*discoveryv1.EndpointSlice{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-1",
						Namespace: "default",
						Labels: map[string]string{
							"kubernetes.io/service-name": "svc-1",
						},
					},
					Endpoints: []discoveryv1.Endpoint{
						{
							Addresses: []string{testNodeIPv4},
						},
					},
				},
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-2",
						Namespace: "default",
						Labels: map[string]string{
							"kubernetes.io/service-name": "svc-2",
						},
					},
					Endpoints: []discoveryv1.Endpoint{
						{
							Addresses: []string{testNodeIPv4},
						},
					},
				},
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc-3",
						Namespace: "default",
						Labels: map[string]string{
							"kubernetes.io/service-name": "svc-3",
						},
					},
					Endpoints: []discoveryv1.Endpoint{
						{
							Addresses: []string{testNodeIPv4},
						},
					},
				},
			},
			map[string]bool{
				"10.0.0.1/32":   true,
				"10.0.0.2/32":   true,
				"10.0.0.3/32":   true,
				"1.1.1.1/32":    true,
				"2.2.2.2/32":    true,
				"3.3.3.3/32":    true,
				"4.4.4.4/32":    true,
				"10.0.255.1/32": true,
				"10.0.255.2/32": true,
			},
		},
	}

	for _, testcase := range testcases {
		t.Run(testcase.name, func(t *testing.T) {
			go testcase.nrc.bgpServer.Serve()
			global := &gobgpapi.Global{
				Asn:        1,
				RouterId:   "10.0.0.0",
				ListenPort: 10000,
			}
			err := testcase.nrc.bgpServer.StartBgp(context.Background(), &gobgpapi.StartBgpRequest{Global: global})
			if err != nil {
				t.Fatalf("failed to start BGP server: %v", err)
			}
			defer func() {
				if err := testcase.nrc.bgpServer.StopBgp(context.Background(), &gobgpapi.StopBgpRequest{}); err != nil {
					t.Fatalf("failed to stop BGP server : %s", err)
				}
			}()

			var events []*apiutil.Path
			eventMu := sync.Mutex{}
			err = testcase.nrc.bgpServer.WatchEvent(context.Background(), gobgp.WatchEventMessageCallbacks{
				OnBestPath: func(paths []*apiutil.Path, _ time.Time) {
					for _, p := range paths {
						if p.Family == bgppkt.RF_IPv4_UC || p.Family == bgppkt.RF_IPv6_UC {
							func() {
								defer eventMu.Unlock()
								eventMu.Lock()
								events = append(events, p)
							}()
						}
					}
				},
			}, gobgp.WatchBestPath(true))
			if err != nil {
				t.Fatalf("failed to register callback to mortor global routing table: %v", err)
			}

			clientset := fake.NewSimpleClientset()
			startInformersForRoutes(t, testcase.nrc, clientset)

			err = createServices(clientset, testcase.existingServices)
			if err != nil {
				t.Fatalf("failed to create existing services: %v", err)
			}

			err = createEndpointSlices(clientset, testcase.existingEndpoints)
			if err != nil {
				t.Fatalf("failed to create existing endpoint slices: %v", err)
			}

			waitForListerWithTimeout(testcase.nrc.svcLister, time.Second*10, t)

			// By default do not advertise any IPs
			testcase.nrc.advertiseClusterIP = false
			testcase.nrc.advertiseExternalIP = false
			testcase.nrc.advertiseLoadBalancerIP = false

			toAdvertise, toWithdraw, _ := testcase.nrc.getVIPs()
			require.NoError(t, testcase.nrc.advertiseVIPs(toAdvertise))
			require.NoError(t, testcase.nrc.withdrawVIPs(toWithdraw))

			timeoutCh := time.After(time.Second * 10)
			ticker := time.NewTicker(100 * time.Millisecond)

		L:
			for {
				select {
				case <-timeoutCh:
					t.Fatalf("timeout exceeded waiting for %d watch events, got %d", len(testcase.watchEvents), len(events))
				case <-ticker.C:
					stopLoop := func() bool {
						defer eventMu.Unlock()
						eventMu.Lock()
						return len(events) == len(testcase.watchEvents)
					}()
					if stopLoop {
						break L
					}
				}
			}

			defer eventMu.Unlock()
			eventMu.Lock()
			for _, path := range events {
				// apiutil.Path has the NLRI as a native BGP type directly
				ipPrefix, ok := path.Nlri.(*bgppkt.IPAddrPrefix)
				if !ok {
					t.Fatalf("Unexpected NLRI type: %T", path.Nlri)
				}
				advertisedPrefix := ipPrefix.Prefix.String()
				if _, ok := testcase.watchEvents[advertisedPrefix]; !ok {
					t.Errorf("got unexpected path: %v", advertisedPrefix)
				}
			}
		})
	}
}

func Test_nodeHasEndpointsForService(t *testing.T) {
	testcases := []struct {
		name             string
		nrc              *NetworkRoutingController
		existingService  *v1core.Service
		existingEndpoint *discoveryv1.EndpointSlice
		nodeHasEndpoints bool
	}{
		{
			"node has endpoints for service",
			&NetworkRoutingController{
				krNode: &utils.LocalKRNode{
					KRNode: utils.KRNode{
						NodeName:      "node-1",
						PrimaryIP:     net.ParseIP(testNodeIPv4),
						NodeIPv4Addrs: map[v1core.NodeAddressType][]net.IP{v1core.NodeInternalIP: {net.ParseIP(testNodeIPv4)}},
					},
				},
			},
			&v1core.Service{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "svc-1",
					Namespace: "default",
				},
				Spec: v1core.ServiceSpec{
					Type:                  ClusterIPST,
					ClusterIP:             "10.0.0.1",
					ExternalIPs:           []string{"1.1.1.1", "2.2.2.2"},
					InternalTrafficPolicy: &testClusterIntTrafPol,
					ExternalTrafficPolicy: testClusterExtTrafPol,
				},
			},
			&discoveryv1.EndpointSlice{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "svc-1",
					Namespace: "default",
					Labels: map[string]string{
						"kubernetes.io/service-name": "svc-1",
					},
				},
				Endpoints: []discoveryv1.Endpoint{
					{
						Addresses: []string{"172.20.1.1"},
						NodeName:  new("node-1"),
					},
					{
						Addresses: []string{"172.20.1.2"},
						NodeName:  new("node-2"),
					},
				},
			},
			true,
		},
		{
			"node has no endpoints for service",
			&NetworkRoutingController{
				krNode: &utils.LocalKRNode{
					KRNode: utils.KRNode{
						NodeName:      "node-1",
						PrimaryIP:     net.ParseIP(testNodeIPv4),
						NodeIPv4Addrs: map[v1core.NodeAddressType][]net.IP{v1core.NodeInternalIP: {net.ParseIP(testNodeIPv4)}},
					},
				},
			},
			&v1core.Service{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "svc-1",
					Namespace: "default",
				},
				Spec: v1core.ServiceSpec{
					Type:                  ClusterIPST,
					ClusterIP:             "10.0.0.1",
					ExternalIPs:           []string{"1.1.1.1", "2.2.2.2"},
					InternalTrafficPolicy: &testClusterIntTrafPol,
					ExternalTrafficPolicy: testClusterExtTrafPol,
				},
			},
			&discoveryv1.EndpointSlice{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "svc-1",
					Namespace: "default",
					Labels: map[string]string{
						"kubernetes.io/service-name": "svc-1",
					},
				},
				Endpoints: []discoveryv1.Endpoint{
					{
						Addresses: []string{"172.20.1.1"},
						NodeName:  new("node-2"),
					},
					{
						Addresses: []string{"172.20.1.2"},
						NodeName:  new("node-3"),
					},
				},
			},
			false,
		},
	}

	for _, testcase := range testcases {
		t.Run(testcase.name, func(t *testing.T) {
			clientset := fake.NewSimpleClientset()
			startInformersForRoutes(t, testcase.nrc, clientset)

			_, err := clientset.DiscoveryV1().EndpointSlices("default").Create(context.Background(), testcase.existingEndpoint, metav1.CreateOptions{})
			if err != nil {
				t.Fatalf("failed to create existing endpoints: %v", err)
			}

			_, err = clientset.CoreV1().Services("default").Create(context.Background(), testcase.existingService, metav1.CreateOptions{})
			if err != nil {
				t.Fatalf("failed to create existing services: %v", err)
			}

			waitForListerWithTimeout(testcase.nrc.svcLister, time.Second*10, t)
			waitForListerWithTimeout(testcase.nrc.epSliceLister, time.Second*10, t)

			nodeHasEndpoints, err := testcase.nrc.nodeHasEndpointsForService(testcase.existingService)
			if err != nil {
				t.Errorf("unexpected error: %v", err)
			}
			if nodeHasEndpoints != testcase.nodeHasEndpoints {
				t.Logf("expected nodeHasEndpoints: %v", testcase.nodeHasEndpoints)
				t.Logf("actual nodeHasEndpoints: %v", nodeHasEndpoints)
				t.Error("unexpected nodeHasEndpoints")
			}
		})
	}
}

func Test_nodeHasEndpointsForService_readiness(t *testing.T) {
	localEndpoint := func(address string, ready, serving bool) discoveryv1.Endpoint {
		return discoveryv1.Endpoint{
			Addresses: []string{address},
			NodeName:  new("node-1"),
			Conditions: discoveryv1.EndpointConditions{
				Ready:   new(ready),
				Serving: new(serving),
			},
		}
	}

	testcases := []struct {
		name      string
		endpoints []discoveryv1.Endpoint
		want      bool
	}{
		{
			name:      "local endpoint that is neither ready nor serving is not counted",
			endpoints: []discoveryv1.Endpoint{localEndpoint("172.20.1.1", false, false)},
			want:      false,
		},
		{
			name:      "local ready endpoint is counted",
			endpoints: []discoveryv1.Endpoint{localEndpoint("172.20.1.1", true, true)},
			want:      true,
		},
		{
			name: "local serving terminating endpoint is counted",
			endpoints: []discoveryv1.Endpoint{
				{
					Addresses:  []string{"172.20.1.1"},
					NodeName:   new("node-1"),
					Conditions: discoveryv1.EndpointConditions{Ready: new(false), Serving: new(true), Terminating: new(true)},
				},
			},
			want: true,
		},
		{
			name:      "local serving endpoint that is not terminating is not counted",
			endpoints: []discoveryv1.Endpoint{localEndpoint("172.20.1.1", false, true)},
			want:      false,
		},
		{
			name: "local mirrored not ready endpoint with nil serving is not counted",
			endpoints: []discoveryv1.Endpoint{
				{
					Addresses:  []string{"172.20.1.1"},
					NodeName:   new("node-1"),
					Conditions: discoveryv1.EndpointConditions{Ready: new(false)},
				},
			},
			want: false,
		},
		{
			name: "not-ready local endpoint is not counted when only a remote endpoint is ready",
			endpoints: []discoveryv1.Endpoint{
				localEndpoint("172.20.1.1", false, false),
				{
					Addresses:  []string{"172.20.2.1"},
					NodeName:   new("node-2"),
					Conditions: discoveryv1.EndpointConditions{Ready: new(true), Serving: new(true)},
				},
			},
			want: false,
		},
		{
			name: "ready local endpoint is counted alongside a not-ready local endpoint",
			endpoints: []discoveryv1.Endpoint{
				localEndpoint("172.20.1.1", false, false),
				localEndpoint("172.20.1.2", true, true),
			},
			want: true,
		},
		{
			name: "nil conditions are interpreted as ready per the EndpointSlice API",
			endpoints: []discoveryv1.Endpoint{
				{
					Addresses: []string{"172.20.1.1"},
					NodeName:  new("node-1"),
				},
			},
			want: true,
		},
	}

	for _, testcase := range testcases {
		t.Run(testcase.name, func(t *testing.T) {
			nrc := &NetworkRoutingController{
				krNode: &utils.LocalKRNode{
					KRNode: utils.KRNode{
						NodeName:      "node-1",
						PrimaryIP:     net.ParseIP(testNodeIPv4),
						NodeIPv4Addrs: map[v1core.NodeAddressType][]net.IP{v1core.NodeInternalIP: {net.ParseIP(testNodeIPv4)}},
					},
				},
			}
			clientset := fake.NewSimpleClientset()
			startInformersForRoutes(t, nrc, clientset)

			svc := &v1core.Service{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "svc-1",
					Namespace: "default",
				},
				Spec: v1core.ServiceSpec{
					Type:      ClusterIPST,
					ClusterIP: "10.0.0.1",
				},
			}
			epSlice := &discoveryv1.EndpointSlice{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "svc-1",
					Namespace: "default",
					Labels:    map[string]string{discoveryv1.LabelServiceName: "svc-1"},
				},
				Endpoints: testcase.endpoints,
			}

			_, err := clientset.DiscoveryV1().EndpointSlices("default").Create(context.Background(), epSlice,
				metav1.CreateOptions{})
			if err != nil {
				t.Fatalf("failed to create existing endpoint slice: %v", err)
			}

			_, err = clientset.CoreV1().Services("default").Create(context.Background(), svc, metav1.CreateOptions{})
			if err != nil {
				t.Fatalf("failed to create existing service: %v", err)
			}

			waitForListerWithTimeout(nrc.svcLister, time.Second*10, t)
			waitForListerWithTimeout(nrc.epSliceLister, time.Second*10, t)

			got, err := nrc.nodeHasEndpointsForService(svc)
			require.NoError(t, err)
			assert.Equal(t, testcase.want, got)
		})
	}
}

func Test_advertisePodRoute(t *testing.T) {
	testcases := []struct {
		name        string
		nrc         *NetworkRoutingController
		envNodeName string
		node        *v1core.Node
		// the key is the subnet from the watch event
		watchEvents map[string]bool
	}{
		{
			"add bgp path for pod cidr using NODE_NAME",
			&NetworkRoutingController{
				bgpServer:    gobgp.NewBgpServer(),
				podCidr:      "172.20.0.0/24",
				podIPv4CIDRs: []string{"172.20.0.0/24"},
				krNode: &utils.LocalKRNode{
					KRNode: utils.KRNode{
						NodeName:      "node-1",
						PrimaryIP:     net.ParseIP(testNodeIPv4),
						NodeIPv4Addrs: map[v1core.NodeAddressType][]net.IP{v1core.NodeInternalIP: {net.ParseIP(testNodeIPv4)}},
					},
				},
			},
			"node-1",
			&v1core.Node{
				ObjectMeta: metav1.ObjectMeta{
					Name: "node-1",
				},
				Spec: v1core.NodeSpec{
					PodCIDR: "172.20.0.0/24",
					PodCIDRs: []string{
						"172.20.0.0/24",
					},
				},
			},
			map[string]bool{
				"172.20.0.0/24": true,
			},
		},
		{
			"add bgp path for pod cidr using hostname override",
			&NetworkRoutingController{
				bgpServer:        gobgp.NewBgpServer(),
				hostnameOverride: "node-1",
				podCidr:          "172.20.0.0/24",
				podIPv4CIDRs:     []string{"172.20.0.0/24"},
				krNode: &utils.LocalKRNode{
					KRNode: utils.KRNode{
						NodeName:      "node-1",
						PrimaryIP:     net.ParseIP(testNodeIPv4),
						NodeIPv4Addrs: map[v1core.NodeAddressType][]net.IP{v1core.NodeInternalIP: {net.ParseIP(testNodeIPv4)}},
					},
				},
			},
			"",
			&v1core.Node{
				ObjectMeta: metav1.ObjectMeta{
					Name: "node-1",
				},
				Spec: v1core.NodeSpec{
					PodCIDR: "172.20.0.0/24",
					PodCIDRs: []string{
						"172.20.0.0/24",
					},
				},
			},
			map[string]bool{
				"172.20.0.0/24": true,
			},
		},
		{
			"advertise IPv6 Address when enabled",
			&NetworkRoutingController{
				bgpServer:        gobgp.NewBgpServer(),
				hostnameOverride: "node-1",
				podCidr:          "2001:db8:42:2::/64",
				podIPv6CIDRs:     []string{"2001:db8:42:2::/64"},
				krNode: &utils.LocalKRNode{
					KRNode: utils.KRNode{
						NodeName:      "node-1",
						PrimaryIP:     net.ParseIP(testNodeIPv4),
						NodeIPv4Addrs: map[v1core.NodeAddressType][]net.IP{v1core.NodeInternalIP: {net.ParseIP(testNodeIPv4)}},
						NodeIPv6Addrs: map[v1core.NodeAddressType][]net.IP{
							v1core.NodeInternalIP: {net.IPv6loopback},
						},
					},
				},
			},
			"",
			&v1core.Node{
				ObjectMeta: metav1.ObjectMeta{
					Name: "node-1",
				},
				Spec: v1core.NodeSpec{
					PodCIDR: "2001:db8:42:2::/64",
					PodCIDRs: []string{
						"2001:db8:42:2::/64",
					},
				},
			},
			map[string]bool{
				"2001:db8:42:2::/64": true,
			},
		},
		/* disabling tests for now, as node POD cidr is read just once at the starting of the program
		   Tests needs to be adopted to catch the errors when NetworkRoutingController starts
			{
				"add bgp path for pod cidr without NODE_NAME or hostname override",
				&NetworkRoutingController{
					bgpServer: gobgp.NewBgpServer(),
				},
				"",
				&v1core.Node{
					ObjectMeta: metav1.ObjectMeta{
						Name: "node-1",
					},
					Spec: v1core.NodeSpec{
						PodCIDR: "172.20.0.0/24",
					},
				},
				map[string]bool{},
				errors.New("Failed to get pod CIDR allocated for the node due to: Failed to identify the node by NODE_NAME, hostname or --hostname-override"),
			},
			{
				"node does not have pod cidr set",
				&NetworkRoutingController{
					bgpServer: gobgp.NewBgpServer(),
				},
				"node-1",
				&v1core.Node{
					ObjectMeta: metav1.ObjectMeta{
						Name: "node-1",
					},
					Spec: v1core.NodeSpec{
						PodCIDR: "",
					},
				},
				map[string]bool{},
				errors.New("node.Spec.PodCIDR not set for node: node-1"),
			},
		*/
	}

	for _, testcase := range testcases {
		t.Run(testcase.name, func(t *testing.T) {
			go testcase.nrc.bgpServer.Serve()
			global := &gobgpapi.Global{
				Asn:        1,
				RouterId:   testNodeIPv4,
				ListenPort: 10000,
			}
			err := testcase.nrc.bgpServer.StartBgp(context.Background(), &gobgpapi.StartBgpRequest{Global: global})
			if err != nil {
				t.Fatalf("failed to start BGP server: %v", err)
			}
			defer func() {
				if err := testcase.nrc.bgpServer.StopBgp(context.Background(), &gobgpapi.StopBgpRequest{}); err != nil {
					t.Fatalf("failed to stop BGP server : %s", err)
				}
			}()

			var events []*apiutil.Path
			eventMu := sync.Mutex{}
			err = testcase.nrc.bgpServer.WatchEvent(context.Background(), gobgp.WatchEventMessageCallbacks{
				OnBestPath: func(paths []*apiutil.Path, _ time.Time) {
					for _, p := range paths {
						if p.Family == bgppkt.RF_IPv4_UC || p.Family == bgppkt.RF_IPv6_UC {
							func() {
								defer eventMu.Unlock()
								eventMu.Lock()
								events = append(events, p)
							}()
						}
					}
				},
			}, gobgp.WatchBestPath(true))
			if err != nil {
				t.Fatalf("failed to register callback to mortor global routing table: %v", err)
			}

			clientset := fake.NewSimpleClientset()
			_, err = clientset.CoreV1().Nodes().Create(context.Background(), testcase.node, metav1.CreateOptions{})
			if err != nil {
				t.Fatalf("failed to create node: %v", err)
			}
			testcase.nrc.clientset = clientset

			_ = os.Setenv("NODE_NAME", testcase.envNodeName)
			defer func() { _ = os.Unsetenv("NODE_NAME") }()

			if err := testcase.nrc.advertisePodRoute(); err != nil {
				t.Errorf("unexpected error: %v", err)
			}

			timeoutCh := time.After(time.Second * 10)
			ticker := time.NewTicker(100 * time.Millisecond)

		waitForEvents:
			for {
				select {
				case <-timeoutCh:
					t.Fatalf("timeout exceeded waiting for %d watch events, got %d", len(testcase.watchEvents), len(events))
				case <-ticker.C:
					stopLoop := func() bool {
						defer eventMu.Unlock()
						eventMu.Lock()
						return len(events) == len(testcase.watchEvents)
					}()
					if stopLoop {
						break waitForEvents
					}
				}
			}

			defer eventMu.Unlock()
			eventMu.Lock()
			for _, path := range events {
				// apiutil.Path has the NLRI as a native BGP type directly
				ipPrefix, ok := path.Nlri.(*bgppkt.IPAddrPrefix)
				if !ok {
					t.Fatalf("Unexpected NLRI type: %T", path.Nlri)
				}
				advertisedPrefix := ipPrefix.Prefix.String()
				if _, ok := testcase.watchEvents[advertisedPrefix]; !ok {
					t.Errorf("got unexpected path: %v", advertisedPrefix)
				}
			}
		})
	}
}

func Test_syncInternalPeers(t *testing.T) {
	testcases := []struct {
		name          string
		nrc           *NetworkRoutingController
		existingNodes []*v1core.Node
		neighbors     map[string]bool
	}{
		{
			"sync 1 peer",
			&NetworkRoutingController{
				bgpFullMeshMode: true,
				clientset:       fake.NewSimpleClientset(),
				krNode: &utils.LocalKRNode{
					KRNode: utils.KRNode{
						NodeName:      "node-1",
						PrimaryIP:     net.ParseIP(testNodeIPv4),
						NodeIPv4Addrs: map[v1core.NodeAddressType][]net.IP{v1core.NodeInternalIP: {net.ParseIP(testNodeIPv4)}},
					},
				},
				bgpServer:   gobgp.NewBgpServer(),
				activeNodes: make(map[string]bool),
			},
			[]*v1core.Node{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name: "node-1",
					},
					Status: v1core.NodeStatus{
						Addresses: []v1core.NodeAddress{
							{
								Type:    v1core.NodeInternalIP,
								Address: "10.0.0.1",
							},
						},
					},
				},
			},
			map[string]bool{
				"10.0.0.1": true,
			},
		},
		{
			"sync multiple peers",
			&NetworkRoutingController{
				bgpFullMeshMode: true,
				clientset:       fake.NewSimpleClientset(),
				krNode: &utils.LocalKRNode{
					KRNode: utils.KRNode{
						NodeName:      "node-1",
						PrimaryIP:     net.ParseIP(testNodeIPv4),
						NodeIPv4Addrs: map[v1core.NodeAddressType][]net.IP{v1core.NodeInternalIP: {net.ParseIP(testNodeIPv4)}},
					},
				},
				bgpServer:   gobgp.NewBgpServer(),
				activeNodes: make(map[string]bool),
			},
			[]*v1core.Node{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name: "node-1",
					},
					Status: v1core.NodeStatus{
						Addresses: []v1core.NodeAddress{
							{
								Type:    v1core.NodeInternalIP,
								Address: "10.0.0.1",
							},
						},
					},
				},
				{
					ObjectMeta: metav1.ObjectMeta{
						Name: "node-2",
					},
					Status: v1core.NodeStatus{
						Addresses: []v1core.NodeAddress{
							{
								Type:    v1core.NodeInternalIP,
								Address: "10.0.0.2",
							},
						},
					},
				},
			},
			map[string]bool{
				"10.0.0.1": true,
				"10.0.0.2": true,
			},
		},
		{
			"sync peer with removed nodes",
			&NetworkRoutingController{
				bgpFullMeshMode: true,
				clientset:       fake.NewSimpleClientset(),
				krNode: &utils.LocalKRNode{
					KRNode: utils.KRNode{
						NodeName:      "node-1",
						PrimaryIP:     net.ParseIP(testNodeIPv4),
						NodeIPv4Addrs: map[v1core.NodeAddressType][]net.IP{v1core.NodeInternalIP: {net.ParseIP(testNodeIPv4)}},
					},
				},
				bgpServer: gobgp.NewBgpServer(),
				activeNodes: map[string]bool{
					"10.0.0.2": true,
				},
			},
			[]*v1core.Node{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name: "node-1",
					},
					Status: v1core.NodeStatus{
						Addresses: []v1core.NodeAddress{
							{
								Type:    v1core.NodeInternalIP,
								Address: "10.0.0.1",
							},
						},
					},
				},
			},
			map[string]bool{
				"10.0.0.1": true,
			},
		},
		{
			"sync multiple peers with full mesh disabled",
			&NetworkRoutingController{
				bgpFullMeshMode: false,
				clientset:       fake.NewSimpleClientset(),
				krNode: &utils.LocalKRNode{
					KRNode: utils.KRNode{
						NodeName:      "node-1",
						PrimaryIP:     net.ParseIP(testNodeIPv4),
						NodeIPv4Addrs: map[v1core.NodeAddressType][]net.IP{v1core.NodeInternalIP: {net.ParseIP(testNodeIPv4)}},
					},
				},
				bgpServer:     gobgp.NewBgpServer(),
				activeNodes:   make(map[string]bool),
				nodeAsnNumber: 100,
			},
			[]*v1core.Node{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name: "node-1",
						Annotations: map[string]string{
							"kube-router.io/node.asn": "100",
						},
					},
					Status: v1core.NodeStatus{
						Addresses: []v1core.NodeAddress{
							{
								Type:    v1core.NodeInternalIP,
								Address: "10.0.0.1",
							},
						},
					},
				},
				{
					ObjectMeta: metav1.ObjectMeta{
						Name: "node-2",
					},
					Status: v1core.NodeStatus{
						Addresses: []v1core.NodeAddress{
							{
								Type:    v1core.NodeInternalIP,
								Address: "10.0.0.2",
							},
						},
					},
				},
			},
			map[string]bool{
				"10.0.0.1": true,
			},
		},
	}

	for _, testcase := range testcases {
		t.Run(testcase.name, func(t *testing.T) {
			go testcase.nrc.bgpServer.Serve()
			global := &gobgpapi.Global{
				Asn:        1,
				RouterId:   testNodeIPv4,
				ListenPort: 10000,
			}
			err := testcase.nrc.bgpServer.StartBgp(context.Background(), &gobgpapi.StartBgpRequest{Global: global})
			if err != nil {
				t.Fatalf("failed to start BGP server: %v", err)
			}
			defer func() {
				if err := testcase.nrc.bgpServer.StopBgp(context.Background(), &gobgpapi.StopBgpRequest{}); err != nil {
					t.Fatalf("failed to stop BGP server : %s", err)
				}
			}()

			startInformersForRoutes(t, testcase.nrc, testcase.nrc.clientset)
			if err = createNodes(testcase.nrc.clientset, testcase.existingNodes); err != nil {
				t.Errorf("failed to create existing nodes: %v", err)
			}
			waitForListerWithTimeout(testcase.nrc.nodeLister, time.Second*10, t)

			require.NoError(t, testcase.nrc.syncInternalPeers())

			neighbors := make(map[string]bool)
			err = testcase.nrc.bgpServer.ListPeer(context.Background(), &gobgpapi.ListPeerRequest{}, func(peer *gobgpapi.Peer) {
				if peer.Conf.NeighborAddress == "" {
					return
				}
				neighbors[peer.Conf.NeighborAddress] = true
			})
			if err != nil {
				t.Errorf("error listing BGP peers: %v", err)
			}
			if !reflect.DeepEqual(testcase.neighbors, neighbors) {
				t.Logf("actual neighbors: %v", neighbors)
				t.Logf("expected neighbors: %v", testcase.neighbors)
				t.Errorf("did not get expected neighbors")
			}

			if !reflect.DeepEqual(testcase.nrc.activeNodes, testcase.neighbors) {
				t.Logf("actual active nodes: %v", testcase.nrc.activeNodes)
				t.Logf("expected active nodes: %v", testcase.neighbors)
				t.Errorf("did not get expected activeNodes")
			}
		})
	}
}

func Test_routeReflectorConfiguration(t *testing.T) {
	testcases := []struct {
		name               string
		nrc                *NetworkRoutingController
		node               *v1core.Node
		expectedRRServer   bool
		expectedRRClient   bool
		expectedClusterID  string
		expectedBgpToStart bool
	}{
		{
			"RR server with int cluster id",
			&NetworkRoutingController{
				bgpFullMeshMode: false,
				bgpPort:         10000,
				clientset:       fake.NewSimpleClientset(),
				krNode: &utils.LocalKRNode{
					KRNode: utils.KRNode{
						NodeName:      "node-1",
						PrimaryIP:     net.ParseIP(testNodeIPv4),
						NodeIPv4Addrs: map[v1core.NodeAddressType][]net.IP{v1core.NodeInternalIP: {net.ParseIP(testNodeIPv4)}},
					},
				},
				routerID:         testNodeIPv4,
				bgpServer:        gobgp.NewBgpServer(),
				activeNodes:      make(map[string]bool),
				nodeAsnNumber:    100,
				hostnameOverride: "node-1",
			},
			&v1core.Node{
				ObjectMeta: metav1.ObjectMeta{
					Name: "node-1",
					Annotations: map[string]string{
						"kube-router.io/node.asn": "100",
						rrServerAnnotation:        "1",
					},
				},
			},
			true,
			false,
			"1",
			true,
		},
		{
			"RR server with IPv4 cluster id",
			&NetworkRoutingController{
				bgpFullMeshMode: false,
				bgpPort:         10000,
				clientset:       fake.NewSimpleClientset(),
				krNode: &utils.LocalKRNode{
					KRNode: utils.KRNode{
						NodeName:      "node-1",
						PrimaryIP:     net.ParseIP(testNodeIPv4),
						NodeIPv4Addrs: map[v1core.NodeAddressType][]net.IP{v1core.NodeInternalIP: {net.ParseIP(testNodeIPv4)}},
					},
				},
				routerID:         testNodeIPv4,
				bgpServer:        gobgp.NewBgpServer(),
				activeNodes:      make(map[string]bool),
				nodeAsnNumber:    100,
				hostnameOverride: "node-1",
			},
			&v1core.Node{
				ObjectMeta: metav1.ObjectMeta{
					Name: "node-1",
					Annotations: map[string]string{
						"kube-router.io/node.asn": "100",
						rrServerAnnotation:        "10.0.0.1",
					},
				},
			},
			true,
			false,
			"10.0.0.1",
			true,
		},
		{
			"RR client with int cluster id",
			&NetworkRoutingController{
				bgpFullMeshMode: false,
				bgpPort:         10000,
				clientset:       fake.NewSimpleClientset(),
				krNode: &utils.LocalKRNode{
					KRNode: utils.KRNode{
						NodeName:      "node-1",
						PrimaryIP:     net.ParseIP(testNodeIPv4),
						NodeIPv4Addrs: map[v1core.NodeAddressType][]net.IP{v1core.NodeInternalIP: {net.ParseIP(testNodeIPv4)}},
					},
				},
				routerID:         testNodeIPv4,
				bgpServer:        gobgp.NewBgpServer(),
				activeNodes:      make(map[string]bool),
				nodeAsnNumber:    100,
				hostnameOverride: "node-1",
			},
			&v1core.Node{
				ObjectMeta: metav1.ObjectMeta{
					Name: "node-1",
					Annotations: map[string]string{
						"kube-router.io/node.asn": "100",
						rrClientAnnotation:        "1",
					},
				},
			},
			false,
			true,
			"1",
			true,
		},
		{
			"RR client with IPv4 cluster id",
			&NetworkRoutingController{
				bgpFullMeshMode: false,
				bgpPort:         10000,
				clientset:       fake.NewSimpleClientset(),
				krNode: &utils.LocalKRNode{
					KRNode: utils.KRNode{
						NodeName:      "node-1",
						PrimaryIP:     net.ParseIP(testNodeIPv4),
						NodeIPv4Addrs: map[v1core.NodeAddressType][]net.IP{v1core.NodeInternalIP: {net.ParseIP(testNodeIPv4)}},
					},
				},
				routerID:         testNodeIPv4,
				bgpServer:        gobgp.NewBgpServer(),
				activeNodes:      make(map[string]bool),
				nodeAsnNumber:    100,
				hostnameOverride: "node-1",
			},
			&v1core.Node{
				ObjectMeta: metav1.ObjectMeta{
					Name: "node-1",
					Annotations: map[string]string{
						"kube-router.io/node.asn": "100",
						rrClientAnnotation:        "10.0.0.1",
					},
				},
			},
			false,
			true,
			"10.0.0.1",
			true,
		},
		{
			"RR server with unparseable cluster id",
			&NetworkRoutingController{
				bgpFullMeshMode: false,
				bgpPort:         10000,
				clientset:       fake.NewSimpleClientset(),
				krNode: &utils.LocalKRNode{
					KRNode: utils.KRNode{
						NodeName:      "node-1",
						PrimaryIP:     net.ParseIP(testNodeIPv4),
						NodeIPv4Addrs: map[v1core.NodeAddressType][]net.IP{v1core.NodeInternalIP: {net.ParseIP(testNodeIPv4)}},
					},
				},
				bgpServer:        gobgp.NewBgpServer(),
				activeNodes:      make(map[string]bool),
				nodeAsnNumber:    100,
				hostnameOverride: "node-1",
			},
			&v1core.Node{
				ObjectMeta: metav1.ObjectMeta{
					Name: "node-1",
					Annotations: map[string]string{
						"kube-router.io/node.asn": "100",
						rrServerAnnotation:        "hello world",
					},
				},
			},
			false,
			false,
			"",
			false,
		},
		{
			"RR client with unparseable cluster id",
			&NetworkRoutingController{
				bgpFullMeshMode: false,
				bgpPort:         10000,
				clientset:       fake.NewSimpleClientset(),
				krNode: &utils.LocalKRNode{
					KRNode: utils.KRNode{
						NodeName:      "node-1",
						PrimaryIP:     net.ParseIP(testNodeIPv4),
						NodeIPv4Addrs: map[v1core.NodeAddressType][]net.IP{v1core.NodeInternalIP: {net.ParseIP(testNodeIPv4)}},
					},
				},
				bgpServer:        gobgp.NewBgpServer(),
				activeNodes:      make(map[string]bool),
				nodeAsnNumber:    100,
				hostnameOverride: "node-1",
			},
			&v1core.Node{
				ObjectMeta: metav1.ObjectMeta{
					Name: "node-1",
					Annotations: map[string]string{
						"kube-router.io/node.asn": "100",
						rrClientAnnotation:        "hello world",
					},
				},
			},
			false,
			false,
			"",
			false,
		},
	}

	for _, testcase := range testcases {
		t.Run(testcase.name, func(t *testing.T) {
			if err := createNodes(testcase.nrc.clientset, []*v1core.Node{testcase.node}); err != nil {
				t.Errorf("failed to create existing nodes: %v", err)
			}

			err := testcase.nrc.startBgpServer(false)
			if err == nil {
				defer func() {
					if err := testcase.nrc.bgpServer.StopBgp(context.Background(), &gobgpapi.StopBgpRequest{}); err != nil {
						t.Fatalf("failed to stop BGP server : %s", err)
					}
				}()
			}

			if testcase.expectedBgpToStart {
				if err != nil {
					t.Fatalf("failed to start BGP server: %v", err)
				}
				if testcase.expectedRRServer != testcase.nrc.bgpRRServer {
					t.Error("Node suppose to be RR server")
				}
				if testcase.expectedRRClient != testcase.nrc.bgpRRClient {
					t.Error("Node suppose to be RR client")
				}
				if testcase.expectedClusterID != testcase.nrc.bgpClusterID {
					t.Errorf("Node suppose to have cluster id '%s' but got %s", testcase.expectedClusterID, testcase.nrc.bgpClusterID)
				}
			} else if err == nil {
				t.Fatal("mis-configured BGP server is not supposed to start")
			}
		})
	}
}

func Test_bgpPeerConfigsFromAnnotations(t *testing.T) {
	testCases := []struct {
		name             string
		nodeAnnotations  map[string]string
		expected         bgp.PeerConfigs
		errorContains    string
		errorNotContains string
	}{
		{
			name:            "node annotations are empty",
			nodeAnnotations: map[string]string{},
		},
		{
			name: "combined bgp peers config annotation",
			nodeAnnotations: map[string]string{
				peersAnnotation: `- remoteip: 10.0.0.1
  remoteasn: 64640
  password: cGFzc3dvcmQ=
  localip: 192.168.0.1
- remoteip: 10.0.0.2
  remoteasn: 64641
  password: cGFzc3dvcmQ=
  localip: 192.168.0.2`,
			},
			expected: func() bgp.PeerConfigs {
				peer1, _ := bgp.NewPeerConfig("10.0.0.1", 64640, nil, "password", "192.168.0.1", bgp.BFDConfig{})
				peer2, _ := bgp.NewPeerConfig("10.0.0.2", 64641, nil, "password", "192.168.0.2", bgp.BFDConfig{})
				return bgp.PeerConfigs{peer1, peer2}
			}(),
		},
		{
			name: "bgp peers config annotation with bfd",
			nodeAnnotations: map[string]string{
				peersAnnotation: `- remoteip: 10.0.0.1
  remoteasn: 64640
  password: cGFzc3dvcmQ=
  localip: 192.168.0.1
  bfd:
    enabled: true
    port: 37850
    detection_multiplier: 2
    desired_min_tx_interval: 2
    required_min_rx_interval: 2
- remoteip: 10.0.0.2
  remoteasn: 64641
  password: cGFzc3dvcmQ=
  localip: 192.168.0.2`,
			},
			expected: func() bgp.PeerConfigs {
				peer1, _ := bgp.NewPeerConfig(
					"10.0.0.1",
					64640,
					nil,
					"password",
					"192.168.0.1",
					bgp.BFDConfig{
						Enabled:               true,
						Port:                  new(uint32(37850)),
						DetectionMultiplier:   new(uint32(2)),
						DesiredMinTxInterval:  new(uint32(2)),
						RequiredMinRxInterval: new(uint32(2)),
					},
				)
				peer2, _ := bgp.NewPeerConfig("10.0.0.2", 64641, nil, "password", "192.168.0.2", bgp.BFDConfig{})
				return bgp.PeerConfigs{peer1, peer2}
			}(),
		},
		{
			name: "combined bgp peers config annotation with mix of local IPs, passwords, and ports being set",
			nodeAnnotations: map[string]string{
				peersAnnotation: `- remoteip: 10.0.0.1
  remoteasn: 64640
  password: cGFzc3dvcmQ=
  localip: 192.168.0.1
- remoteip: 10.0.0.2
  remoteasn: 64641
  localip: 192.168.0.2
  port: 180
- remoteip: 10.0.0.3
  password: cGFzc3dvcmQ=
  remoteasn: 64642
  port: 181`,
			},
			expected: func() bgp.PeerConfigs {
				peer1, err := bgp.NewPeerConfig("10.0.0.1", 64640, nil, "password", "192.168.0.1", bgp.BFDConfig{})
				if err != nil {
					t.Fatalf("should not have gotten error constructing PeerConfig but got one: %s", err)
				}
				port2 := uint32(180)
				peer2, err := bgp.NewPeerConfig("10.0.0.2", 64641, &port2, "", "192.168.0.2", bgp.BFDConfig{})
				if err != nil {
					t.Fatalf("should not have gotten error constructing PeerConfig but got one: %s", err)
				}
				port3 := uint32(181)
				peer3, err := bgp.NewPeerConfig("10.0.0.3", 64642, &port3, "password", "", bgp.BFDConfig{})
				if err != nil {
					t.Fatalf("should not have gotten error constructing PeerConfig but got one: %s", err)
				}
				return bgp.PeerConfigs{peer1, peer2, peer3}
			}(),
		},
		{
			name: "combined bgp peers config annotation with one peer missing remote ip returns error",
			nodeAnnotations: map[string]string{
				peersAnnotation: `- remoteip: 10.0.0.1
  remoteasn: 64640
  port: 180
- remoteasn: 64641
  password: cGFzc3dvcmQ=
  localip: 192.168.0.2`,
			},
			errorContains: "remoteip cannot be empty",
		},
		{
			name: "combined bgp peers config annotation with one peer missing remote asn returns error",
			nodeAnnotations: map[string]string{
				peersAnnotation: `- remoteip: 10.0.0.1
  remoteasn: 64640
  port: 180
- remoteip: 10.0.0.2
  password: cGFzc3dvcmQ=
  localip: 192.168.0.2`,
			},
			errorContains: "remoteasn cannot be empty",
		},
		{
			name: "combined bgp peers config annotation with invalid yaml does not leak password",
			nodeAnnotations: map[string]string{
				peersAnnotation: `- remoteip: 10.0.0.1
  password: cGFzc3dvcmQ=
  remoteasn: [64640`,
			},
			errorContains:    "failed to parse " + peersAnnotation + " annotation",
			errorNotContains: "cGFzc3dvcmQ=",
		},
		{
			name: "combined bgp peers config annotation with invalid field type does not leak password",
			nodeAnnotations: map[string]string{
				peersAnnotation: `- remoteip: 10.0.0.1
  remoteasn: notanumber
  password: cGFzc3dvcmQ=`,
			},
			errorContains:    "failed to parse " + peersAnnotation + " annotation",
			errorNotContains: "cGFzc3dvcmQ=",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(st *testing.T) {
			bgpPeerCfgs, err := bgpPeerConfigsFromAnnotations(tc.nodeAnnotations, "")
			if tc.errorContains != "" {
				assert.ErrorContains(st, err, tc.errorContains)
				if tc.errorNotContains != "" {
					assert.NotContains(st, err.Error(), tc.errorNotContains)
				}
			} else {
				require.NoError(t, err)
				if !cmp.Equal(tc.expected, bgpPeerCfgs, cmp.AllowUnexported(bgp.PeerConfig{})) {
					diff := cmp.Diff(tc.expected, bgpPeerCfgs, cmp.AllowUnexported(bgp.PeerConfig{}))
					t.Errorf("BGP peer config mismatch:\n%s", diff)
				}
			}
		})
	}
}

func Test_bgpPeerConfigsFromIndividualAnnotations(t *testing.T) {
	// #nosec G101: not real passwords
	testCases := []struct {
		name            string
		nodeAnnotations map[string]string
		expected        bgp.PeerConfigs
		errorContains   string
	}{
		{
			name: "individual bgp peers config annotations",
			nodeAnnotations: map[string]string{
				peerIPAnnotation:       "10.0.0.1,10.0.0.2",
				peerASNAnnotation:      "64640,64641",
				peerPasswordAnnotation: "cGFzc3dvcmQ=,cGFzc3dvcmQ=",
				peerLocalIPAnnotation:  "192.168.0.1,192.168.0.2",
				peerPortAnnotation:     "180,181",
			},
			expected: func() bgp.PeerConfigs {
				port1 := uint32(180)
				port2 := uint32(181)
				peer1, _ := bgp.NewPeerConfig("10.0.0.1", 64640, &port1, "password", "192.168.0.1", bgp.BFDConfig{})
				peer2, _ := bgp.NewPeerConfig("10.0.0.2", 64641, &port2, "password", "192.168.0.2", bgp.BFDConfig{})
				return bgp.PeerConfigs{peer1, peer2}
			}(),
		},
		{
			name: "individual bgp peers config annotations with some blank passwords",
			nodeAnnotations: map[string]string{
				peerIPAnnotation:       "10.0.0.1,10.0.0.2",
				peerASNAnnotation:      "64640,64641",
				peerPasswordAnnotation: ",cGFzc3dvcmQ=",
				peerLocalIPAnnotation:  "192.168.0.1,192.168.0.2",
				peerPortAnnotation:     "180,181",
			},
			expected: func() bgp.PeerConfigs {
				port1 := uint32(180)
				port2 := uint32(181)
				peer1, _ := bgp.NewPeerConfig("10.0.0.1", 64640, &port1, "", "192.168.0.1", bgp.BFDConfig{})
				peer2, _ := bgp.NewPeerConfig("10.0.0.2", 64641, &port2, "password", "192.168.0.2", bgp.BFDConfig{})
				return bgp.PeerConfigs{peer1, peer2}
			}(),
		},
		{
			name: "individual bgp peers config annotations without matching number of passwords returns error",
			nodeAnnotations: map[string]string{
				peerIPAnnotation:       "10.0.0.1,10.0.0.2",
				peerASNAnnotation:      "64640,64641",
				peerPasswordAnnotation: "cGFzc3dvcmQ=",
				peerLocalIPAnnotation:  "192.168.0.2,",
			},
			errorContains: "The number of passwords should either be zero, or one per peer router.",
		},
		{
			name: "individual bgp peers config annotations without matching number of ports returns error",
			nodeAnnotations: map[string]string{
				peerIPAnnotation:       "10.0.0.1,10.0.0.2",
				peerASNAnnotation:      "64640,64641",
				peerPasswordAnnotation: "cGFzc3dvcmQ=,cGFzc3dvcmQ=",
				peerLocalIPAnnotation:  "192.168.0.1,192.168.0.2",
				peerPortAnnotation:     "180",
			},
			errorContains: "The number of ports should either be zero, or one per peer router",
		},
		{
			name: "individual bgp peers config annotations without matching number of local IPs returns error",
			nodeAnnotations: map[string]string{
				peerIPAnnotation:       "10.0.0.1,10.0.0.2",
				peerASNAnnotation:      "64640,64641",
				peerPasswordAnnotation: "cGFzc3dvcmQ=,cGFzc3dvcmQ=",
				peerLocalIPAnnotation:  "192.168.0.2",
				peerPortAnnotation:     "180,181",
			},
			errorContains: "The number of localIPs should either be zero, or one per peer router",
		},
		{
			name: "individual bgp peers config annotations without matching number of peer IPs returns error",
			nodeAnnotations: map[string]string{
				peerIPAnnotation:       "10.0.0.1",
				peerASNAnnotation:      "64640,64641",
				peerPasswordAnnotation: "cGFzc3dvcmQ=,cGFzc3dvcmQ=",
				peerLocalIPAnnotation:  "192.168.0.1,192.168.0.2",
			},
			errorContains: "the number of IPs and ASN numbers must be equal",
		},
		{
			name: "individual bgp peers config annotations without matching number of peer ASNs returns error",
			nodeAnnotations: map[string]string{
				peerIPAnnotation:       "10.0.0.1,10.0.0.2",
				peerASNAnnotation:      "64640",
				peerPasswordAnnotation: "cGFzc3dvcmQ=,cGFzc3dvcmQ=",
				peerLocalIPAnnotation:  "192.168.0.1,192.168.0.2",
			},
			errorContains: "the number of IPs and ASN numbers must be equal",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(st *testing.T) {
			bgpPeerCfgs, err := bgpPeerConfigsFromAnnotations(tc.nodeAnnotations, "")
			if tc.errorContains != "" {
				assert.ErrorContains(st, err, tc.errorContains)
			} else {
				require.NoError(t, err)
				if !cmp.Equal(tc.expected, bgpPeerCfgs, cmp.AllowUnexported(bgp.PeerConfig{})) {
					diff := cmp.Diff(tc.expected, bgpPeerCfgs, cmp.AllowUnexported(bgp.PeerConfig{}))
					t.Errorf("BGP peer config mismatch:\n%s", diff)
				}
			}
		})
	}
}

func Test_goBGPListenAddrs(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name              string
		adminAddress      string
		expectedAddresses []string
	}{
		{
			name:              "empty string returns loopback address with port",
			adminAddress:      "",
			expectedAddresses: []string{"127.0.0.1:50051"},
		},
		{
			name:              "invalid IP return loopback address with port",
			adminAddress:      "invalid",
			expectedAddresses: []string{"127.0.0.1:50051"},
		},
		{
			name:              "IPv4 loopback address returns only loopback address with port",
			adminAddress:      "127.0.0.1",
			expectedAddresses: []string{"127.0.0.1:50051"},
		},
		{
			name:              "IPv4 unspecified address returns only unspecified address with port",
			adminAddress:      "0.0.0.0",
			expectedAddresses: []string{"0.0.0.0:50051"},
		},
		{
			name:              "IPv6 loopback address returns only loopback address with port",
			adminAddress:      "::1",
			expectedAddresses: []string{"[::1]:50051"},
		},
		{
			name:              "IPv6 unspecified only returns only unspecified address with port",
			adminAddress:      "::",
			expectedAddresses: []string{"[::]:50051"},
		},
		{
			name:              "IPv4 non-loopback/non-unspecified address returns list of addresses with address and loopback",
			adminAddress:      "10.0.0.1",
			expectedAddresses: []string{"10.0.0.1:50051", "127.0.0.1:50051"},
		},
		{
			name:              "IPv6 non-loopback/non-unspecified address returns list of addresses with address and loopback",
			adminAddress:      "2001:db8::1",
			expectedAddresses: []string{"[2001:db8::1]:50051", "127.0.0.1:50051"},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.expectedAddresses, goBGPListenAddrs(tc.adminAddress, uint16(50051)))
		})
	}
}

/* Disabling test for now. OnNodeUpdate() behaviour is changed. test needs to be adopted.
func Test_OnNodeUpdate(t *testing.T) {
	testcases := []struct {
		name        string
		nrc         *NetworkRoutingController
		nodeEvents  []*watchers.NodeUpdate
		activeNodes map[string]bool
	}{
		{
			"node add event",
			&NetworkRoutingController{
				activeNodes:          make(map[string]bool),
				bgpServer:            gobgp.NewBgpServer(),
				defaultNodeAsnNumber: 1,
				clientset:            fake.NewSimpleClientset(),
			},
			[]*watchers.NodeUpdate{
				{
					Node: &v1core.Node{
						ObjectMeta: metav1.ObjectMeta{
							Name: "node-1",
						},
						Status: v1core.NodeStatus{
							Addresses: []v1core.NodeAddress{
								{
									Type:    v1core.NodeInternalIP,
									Address: "10.0.0.1",
								},
							},
						},
					},
					Op: watchers.ADD,
				},
			},
			map[string]bool{
				"10.0.0.1": true,
			},
		},
		{
			"add multiple nodes",
			&NetworkRoutingController{
				activeNodes:          make(map[string]bool),
				bgpServer:            gobgp.NewBgpServer(),
				defaultNodeAsnNumber: 1,
				clientset:            fake.NewSimpleClientset(),
			},
			[]*watchers.NodeUpdate{
				{
					Node: &v1core.Node{
						ObjectMeta: metav1.ObjectMeta{
							Name: "node-1",
						},
						Status: v1core.NodeStatus{
							Addresses: []v1core.NodeAddress{
								{
									Type:    v1core.NodeInternalIP,
									Address: "10.0.0.1",
								},
							},
						},
					},
					Op: watchers.ADD,
				},
				{
					Node: &v1core.Node{
						ObjectMeta: metav1.ObjectMeta{
							Name: "node-2",
						},
						Status: v1core.NodeStatus{
							Addresses: []v1core.NodeAddress{
								{
									Type:    v1core.NodeExternalIP,
									Address: "1.1.1.1",
								},
							},
						},
					},
					Op: watchers.ADD,
				},
			},
			map[string]bool{
				"10.0.0.1": true,
				"1.1.1.1":  true,
			},
		},
		{
			"add and then delete nodes",
			&NetworkRoutingController{
				activeNodes:          make(map[string]bool),
				bgpServer:            gobgp.NewBgpServer(),
				defaultNodeAsnNumber: 1,
				clientset:            fake.NewSimpleClientset(),
			},
			[]*watchers.NodeUpdate{
				{
					Node: &v1core.Node{
						ObjectMeta: metav1.ObjectMeta{
							Name: "node-1",
						},
						Status: v1core.NodeStatus{
							Addresses: []v1core.NodeAddress{
								{
									Type:    v1core.NodeInternalIP,
									Address: "10.0.0.1",
								},
							},
						},
					},
					Op: watchers.ADD,
				},
				{
					Node: &v1core.Node{
						ObjectMeta: metav1.ObjectMeta{
							Name: "node-1",
						},
						Status: v1core.NodeStatus{
							Addresses: []v1core.NodeAddress{
								{
									Type:    v1core.NodeInternalIP,
									Address: "10.0.0.1",
								},
							},
						},
					},
					Op: watchers.REMOVE,
				},
			},
			map[string]bool{},
		},
	}

	for _, testcase := range testcases {
		t.Run(testcase.name, func(t *testing.T) {
			go testcase.nrc.bgpServer.Serve()
			err := testcase.nrc.bgpServer.Start(&config.Global{
				Config: config.GlobalConfig{
					As:       1,
					RouterId: "10.0.0.0",
					Port:     10000,
				},
			})
			testcase.nrc.bgpServerStarted.Store(true)
			if err != nil {
				t.Fatalf("failed to start BGP server: %v", err)
			}
			defer testcase.nrc.bgpServer.Stop()

			for _, nodeEvent := range testcase.nodeEvents {
				testcase.nrc.OnNodeUpdate(nodeEvent)
			}

			neighbors := testcase.nrc.bgpServer.GetNeighbor("", false)
			for _, neighbor := range neighbors {
				_, exists := testcase.activeNodes[neighbor.Config.NeighborAddress]
				if !exists {
					t.Errorf("expected neighbor: %v doesn't exist", neighbor.Config.NeighborAddress)
				}
			}

			if !reflect.DeepEqual(testcase.nrc.activeNodes, testcase.activeNodes) {
				t.Logf("actual active nodes: %v", testcase.nrc.activeNodes)
				t.Logf("expected active nodes: %v", testcase.activeNodes)
				t.Errorf("did not get expected activeNodes")
			}
		})
	}
}
*/

func createServices(clientset kubernetes.Interface, svcs []*v1core.Service) error {
	for _, svc := range svcs {
		_, err := clientset.CoreV1().Services(svc.ObjectMeta.Namespace).Create(context.Background(), svc, metav1.CreateOptions{})
		if err != nil {
			return err
		}
	}

	return nil
}

func createNodes(clientset kubernetes.Interface, nodes []*v1core.Node) error {
	for _, node := range nodes {
		_, err := clientset.CoreV1().Nodes().Create(context.Background(), node, metav1.CreateOptions{})
		if err != nil {
			return err
		}
	}

	return nil
}

func createEndpointSlices(clientset kubernetes.Interface, endpointSlices []*discoveryv1.EndpointSlice) error {
	for _, es := range endpointSlices {
		_, err := clientset.DiscoveryV1().EndpointSlices(es.ObjectMeta.Namespace).Create(
			context.Background(), es, metav1.CreateOptions{})
		if err != nil {
			return err
		}
	}

	return nil
}

func startInformersForRoutes(t *testing.T, nrc *NetworkRoutingController, clientset kubernetes.Interface) {
	t.Helper()
	informerFactory := informers.NewSharedInformerFactory(clientset, 0)
	svcInformer := informerFactory.Core().V1().Services().Informer()
	epSliceInformer := informerFactory.Discovery().V1().EndpointSlices().Informer()
	nodeInformer := informerFactory.Core().V1().Nodes().Informer()

	err := epSliceInformer.AddIndexers(map[string]cache.IndexFunc{
		indexers.ServiceNameIndex: indexers.ServiceNameIndexFunc,
	})
	if err != nil {
		t.Fatalf("failed to add indexers to endpoint slice informer: %v", err)
	}

	go informerFactory.Start(nil)
	informerFactory.WaitForCacheSync(nil)

	nrc.svcLister = svcInformer.GetIndexer()
	nrc.epSliceLister = epSliceInformer.GetIndexer()
	nrc.nodeLister = nodeInformer.GetIndexer()
}

//nolint:unparam // it doesn't hurt anything to leave timeout here, and increases future flexibility for testing
func waitForListerWithTimeout(lister cache.Indexer, timeout time.Duration, t *testing.T) {
	tick := time.Tick(100 * time.Millisecond)
	timeoutCh := time.After(timeout)
	for {
		select {
		case <-timeoutCh:
			t.Fatal("timeout exceeded waiting for service lister to fill cache")
		case <-tick:
			if len(lister.List()) != 0 {
				return
			}
		}
	}
}

func TestAtomicBoolFieldsNoConcurrentDataRace(t *testing.T) {
	// Verify that bgpServerStarted, initSrcDstCheckDone, and ec2IamAuthorized
	// can be read and written concurrently without a data race.
	// This test is only meaningful when run with -race.
	nrc := &NetworkRoutingController{}
	nrc.bgpServerStarted.Store(false)
	nrc.initSrcDstCheckDone.Store(false)
	nrc.ec2IamAuthorized.Store(true)

	var wg sync.WaitGroup

	// Writers
	wg.Go(func() {
		for i := range 1000 {
			nrc.bgpServerStarted.Store(i%2 == 0)
			nrc.initSrcDstCheckDone.Store(i%2 == 0)
			nrc.ec2IamAuthorized.Store(i%2 != 0)
		}
	})

	// Readers
	wg.Go(func() {
		for range 1000 {
			_ = nrc.bgpServerStarted.Load()
			_ = nrc.initSrcDstCheckDone.Load()
			_ = nrc.ec2IamAuthorized.Load()
		}
	})

	wg.Wait()
}

func Test_receivedUnicastPaths(t *testing.T) {
	peer := netip.MustParseAddr("10.0.0.2")
	peerV6 := netip.MustParseAddr("fd00::2")
	fromPeer := &apiutil.Path{Family: bgppkt.RF_IPv4_UC, PeerAddress: peer}
	fromPeerV6 := &apiutil.Path{Family: bgppkt.RF_IPv6_UC, PeerAddress: peerV6}
	local := &apiutil.Path{Family: bgppkt.RF_IPv4_UC} // locally originated: no peer address
	vpn := &apiutil.Path{Family: bgppkt.RF_IPv4_VPN, PeerAddress: peer}
	multicast := &apiutil.Path{Family: bgppkt.RF_IPv4_MC, PeerAddress: peer}

	tests := []struct {
		name  string
		paths []*apiutil.Path
		want  []*apiutil.Path
	}{
		{
			name:  "paths after one without a peer address are still processed",
			paths: []*apiutil.Path{local, fromPeer, fromPeerV6},
			want:  []*apiutil.Path{fromPeer, fromPeerV6},
		},
		{
			name:  "only IPv4 and IPv6 unicast paths are kept",
			paths: []*apiutil.Path{vpn, fromPeer, multicast, fromPeerV6},
			want:  []*apiutil.Path{fromPeer, fromPeerV6},
		},
		{
			name:  "no paths",
			paths: nil,
			want:  []*apiutil.Path{},
		},
	}

	nrc := &NetworkRoutingController{}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, nrc.receivedUnicastPaths(tt.paths))
		})
	}
}
