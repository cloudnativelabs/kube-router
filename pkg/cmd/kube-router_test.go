package cmd

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/cloudnativelabs/kube-router/v2/pkg/k8s/indexers"
	"github.com/cloudnativelabs/kube-router/v2/pkg/options"
)

func TestNewSharedInformers(t *testing.T) {
	tests := []struct {
		name   string
		config options.KubeRouterConfig
		want   []string
	}{
		{
			name:   "router only",
			config: options.KubeRouterConfig{RunRouter: true},
			want:   []string{"services", "endpointSlices", "nodes"},
		},
		{
			name:   "service proxy only",
			config: options.KubeRouterConfig{RunServiceProxy: true},
			want:   []string{"services", "endpointSlices", "pods"},
		},
		{
			name:   "firewall only",
			config: options.KubeRouterConfig{RunFirewall: true},
			want:   []string{"pods", "namespaces", "networkPolicies"},
		},
		{
			name:   "load balancer allocator only",
			config: options.KubeRouterConfig{RunLoadBalancer: true},
			want:   []string{"services"},
		},
		{
			name: "everything",
			config: options.KubeRouterConfig{
				RunRouter: true, RunServiceProxy: true, RunFirewall: true, RunLoadBalancer: true,
			},
			want: []string{"services", "endpointSlices", "pods", "nodes", "namespaces", "networkPolicies"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			factory := informers.NewSharedInformerFactory(fake.NewClientset(), 0)
			got, err := newSharedInformers(factory, &tt.config)
			require.NoError(t, err)

			registered := map[string]bool{
				"services":        got.Services() != nil,
				"endpointSlices":  got.EndpointSlices() != nil,
				"pods":            got.Pods() != nil,
				"nodes":           got.Nodes() != nil,
				"namespaces":      got.Namespaces() != nil,
				"networkPolicies": got.NetworkPolicies() != nil,
			}
			for name, ok := range registered {
				assert.Equal(t, slices.Contains(tt.want, name), ok, "informer %s", name)
			}

			if got.EndpointSlices() != nil {
				assert.Contains(t, got.EndpointSlices().GetIndexer().GetIndexers(), indexers.ServiceNameIndex)
			}
		})
	}
}
