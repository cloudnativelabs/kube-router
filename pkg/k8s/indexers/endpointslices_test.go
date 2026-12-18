package indexers

import (
	"testing"

	"github.com/stretchr/testify/assert"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestServiceNameIndexFunc(t *testing.T) {
	tests := []struct {
		name string
		obj  any
		want []string
	}{
		{
			name: "service name label",
			obj: &discoveryv1.EndpointSlice{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "web-abc",
				Labels: map[string]string{discoveryv1.LabelServiceName: "web"}}},
			want: []string{"ns/web"},
		},
		{
			name: "label wins over owner reference",
			obj: &discoveryv1.EndpointSlice{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "web-abc",
				Labels:          map[string]string{discoveryv1.LabelServiceName: "web"},
				OwnerReferences: []metav1.OwnerReference{{Kind: "Service", Name: "other"}}}},
			want: []string{"ns/web"},
		},
		{
			name: "owner reference without label",
			obj: &discoveryv1.EndpointSlice{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "web-abc",
				OwnerReferences: []metav1.OwnerReference{{Kind: "Service", Name: "web"}}}},
			want: []string{"ns/web"},
		},
		{
			name: "no service",
			obj:  &discoveryv1.EndpointSlice{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "orphan"}},
			want: []string{},
		},
		{
			name: "not an EndpointSlice",
			obj:  "not a slice",
			want: []string{},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ServiceNameIndexFunc(tt.obj)
			assert.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}
