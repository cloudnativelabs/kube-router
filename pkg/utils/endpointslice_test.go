package utils

import (
	"testing"

	"github.com/stretchr/testify/assert"
	discoveryv1 "k8s.io/api/discovery/v1"
)

func TestEndpointCanReceiveTraffic(t *testing.T) {
	// Based on the Kubernetes EndpointSlices conditions documentation:
	// https://kubernetes.io/docs/concepts/services-networking/endpoint-slices/#conditions
	// Ready is publishNotReadyAddresses || (serving && !terminating).
	tests := []struct {
		name       string
		conditions discoveryv1.EndpointConditions
		want       bool
	}{
		{
			// publishNotReadyAddresses=false, serving=false, terminating=false
			name: "not ready and not serving",
			conditions: discoveryv1.EndpointConditions{
				Ready: new(false), Serving: new(false), Terminating: new(false),
			},
			want: false,
		},
		{
			// publishNotReadyAddresses=false, serving=false, terminating=true
			name: "terminating and not serving",
			conditions: discoveryv1.EndpointConditions{
				Ready: new(false), Serving: new(false), Terminating: new(true),
			},
			want: false,
		},
		{
			// publishNotReadyAddresses=false, serving=true, terminating=false
			name: "ready and serving",
			conditions: discoveryv1.EndpointConditions{
				Ready: new(true), Serving: new(true), Terminating: new(false),
			},
			want: true,
		},
		{
			// publishNotReadyAddresses=false, serving=true, terminating=true
			name: "terminating and still serving",
			conditions: discoveryv1.EndpointConditions{
				Ready: new(false), Serving: new(true), Terminating: new(true),
			},
			want: true,
		},
		{
			// publishNotReadyAddresses=true, serving=false, terminating=false
			name: "published while not serving",
			conditions: discoveryv1.EndpointConditions{
				Ready: new(true), Serving: new(false), Terminating: new(false),
			},
			want: true,
		},
		{
			// publishNotReadyAddresses=true, serving=false, terminating=true
			name: "published while terminating and not serving",
			conditions: discoveryv1.EndpointConditions{
				Ready: new(true), Serving: new(false), Terminating: new(true),
			},
			want: true,
		},
		{
			// publishNotReadyAddresses=true, serving=true, terminating=false
			name: "published and ready",
			conditions: discoveryv1.EndpointConditions{
				Ready: new(true), Serving: new(true), Terminating: new(false),
			},
			want: true,
		},
		{
			// publishNotReadyAddresses=true, serving=true, terminating=true
			name: "published while terminating and serving",
			conditions: discoveryv1.EndpointConditions{
				Ready: new(true), Serving: new(true), Terminating: new(true),
			},
			want: true,
		},
		// Producers other than the EndpointSlice controller don't have to follow the rule above, so we also cover
		// nil conditions and the not ready, serving, not terminating combination it would otherwise rule out
		{
			name:       "nil conditions are interpreted as ready",
			conditions: discoveryv1.EndpointConditions{},
			want:       true,
		},
		{
			// The EndpointSlice mirroring controller only sets ready, this is a mirrored notReadyAddresses entry
			name:       "mirrored not ready endpoint with nil serving and terminating",
			conditions: discoveryv1.EndpointConditions{Ready: new(false)},
			want:       false,
		},
		{
			name: "not ready and serving but not terminating",
			conditions: discoveryv1.EndpointConditions{
				Ready: new(false), Serving: new(true), Terminating: new(false),
			},
			want: false,
		},
		{
			name:       "not ready and terminating with nil serving",
			conditions: discoveryv1.EndpointConditions{Ready: new(false), Terminating: new(true)},
			want:       true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, test.want, EndpointCanReceiveTraffic(discoveryv1.Endpoint{Conditions: test.conditions}))
		})
	}
}

func TestEndpointIsReady(t *testing.T) {
	tests := []struct {
		name  string
		ready *bool
		want  bool
	}{
		{name: "nil is interpreted as true", want: true},
		{name: "explicit true", ready: new(true), want: true},
		{name: "explicit false", ready: new(false), want: false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ep := discoveryv1.Endpoint{Conditions: discoveryv1.EndpointConditions{Ready: test.ready}}
			assert.Equal(t, test.want, EndpointIsReady(ep))
		})
	}
}

func TestEndpointIsServing(t *testing.T) {
	tests := []struct {
		name    string
		serving *bool
		want    bool
	}{
		{name: "nil is interpreted as true", want: true},
		{name: "explicit true", serving: new(true), want: true},
		{name: "explicit false", serving: new(false), want: false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ep := discoveryv1.Endpoint{Conditions: discoveryv1.EndpointConditions{Serving: test.serving}}
			assert.Equal(t, test.want, EndpointIsServing(ep))
		})
	}
}

func TestEndpointIsTerminating(t *testing.T) {
	tests := []struct {
		name        string
		terminating *bool
		want        bool
	}{
		{name: "nil is interpreted as false", want: false},
		{name: "explicit true", terminating: new(true), want: true},
		{name: "explicit false", terminating: new(false), want: false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ep := discoveryv1.Endpoint{Conditions: discoveryv1.EndpointConditions{Terminating: test.terminating}}
			assert.Equal(t, test.want, EndpointIsTerminating(ep))
		})
	}
}
