package utils

import (
	"testing"

	"github.com/stretchr/testify/assert"
	discoveryv1 "k8s.io/api/discovery/v1"
)

func TestEndpointIsReadyOrServing(t *testing.T) {
	tests := []struct {
		name       string
		conditions discoveryv1.EndpointConditions
		want       bool
	}{
		{
			name:       "nil conditions are interpreted as usable",
			conditions: discoveryv1.EndpointConditions{},
			want:       true,
		},
		{
			name:       "ready endpoint is usable",
			conditions: discoveryv1.EndpointConditions{Ready: new(true)},
			want:       true,
		},
		{
			name:       "not ready endpoint with nil serving is usable",
			conditions: discoveryv1.EndpointConditions{Ready: new(false)},
			want:       true,
		},
		{
			name:       "nil ready endpoint with serving disabled is usable",
			conditions: discoveryv1.EndpointConditions{Serving: new(false)},
			want:       true,
		},
		{
			name:       "serving endpoint is usable even when not ready",
			conditions: discoveryv1.EndpointConditions{Ready: new(false), Serving: new(true)},
			want:       true,
		},
		{
			name:       "terminating endpoint that is still serving is usable",
			conditions: discoveryv1.EndpointConditions{Ready: new(false), Serving: new(true), Terminating: new(true)},
			want:       true,
		},
		{
			name:       "not ready and not serving endpoint is not usable",
			conditions: discoveryv1.EndpointConditions{Ready: new(false), Serving: new(false)},
			want:       false,
		},
		{
			name:       "terminating endpoint that is not serving is not usable",
			conditions: discoveryv1.EndpointConditions{Ready: new(false), Serving: new(false), Terminating: new(true)},
			want:       false,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, test.want, EndpointIsReadyOrServing(discoveryv1.Endpoint{Conditions: test.conditions}))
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
