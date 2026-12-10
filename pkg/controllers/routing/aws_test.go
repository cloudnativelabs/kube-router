package routing

import (
	"testing"

	"github.com/stretchr/testify/assert"

	v1core "k8s.io/api/core/v1"
)

func Test_awsInstanceIDs(t *testing.T) {
	node := func(providerID string) *v1core.Node {
		return &v1core.Node{Spec: v1core.NodeSpec{ProviderID: providerID}}
	}

	tests := []struct {
		name  string
		nodes []any
		want  []string
	}{
		{
			name:  "AWS nodes after a node on another provider are still found",
			nodes: []any{node("gce://project/zone/vm-1"), node("aws:///us-east-1a/i-0abc"), node("aws:///us-east-1b/i-0def")},
			want:  []string{"i-0abc", "i-0def"},
		},
		{
			name:  "AWS nodes after a node without a provider ID are still found",
			nodes: []any{node(""), node("aws:///us-east-1a/i-0abc")},
			want:  []string{"i-0abc"},
		},
		{
			name:  "AWS nodes after one with an unparsable provider ID are still found",
			nodes: []any{node("aws:///us-east-1a/i-\x7f"), node("aws:///us-east-1a/i-0abc")},
			want:  []string{"i-0abc"},
		},
		{
			name:  "objects that are not nodes are skipped",
			nodes: []any{"not a node", node("aws:///us-east-1a/i-0abc")},
			want:  []string{"i-0abc"},
		},
		{
			name:  "no AWS nodes",
			nodes: []any{node("gce://project/zone/vm-1")},
			want:  []string{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, awsInstanceIDs(tt.nodes))
		})
	}
}
