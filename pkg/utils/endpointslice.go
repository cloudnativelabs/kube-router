package utils

import (
	discoveryv1 "k8s.io/api/discovery/v1"
)

// EndpointIsReady reports whether an EndpointSlice endpoint is ready to receive traffic.
// A nil ready condition is interpreted as true according to the EndpointSlice API.
func EndpointIsReady(ep discoveryv1.Endpoint) bool {
	return ep.Conditions.Ready == nil || *ep.Conditions.Ready
}

// EndpointIsServing reports whether an EndpointSlice endpoint is able to receive traffic.
// A nil serving condition is interpreted as true according to the EndpointSlice API.
func EndpointIsServing(ep discoveryv1.Endpoint) bool {
	return ep.Conditions.Serving == nil || *ep.Conditions.Serving
}

// EndpointIsTerminating reports whether an EndpointSlice endpoint is terminating.
// A nil terminating condition is interpreted as false according to the EndpointSlice API.
func EndpointIsTerminating(ep discoveryv1.Endpoint) bool {
	return ep.Conditions.Terminating != nil && *ep.Conditions.Terminating
}

// EndpointCanReceiveTraffic reports whether an EndpointSlice endpoint should receive service traffic.
//
// We match kube-proxy here: an endpoint is usable when it's ready, or when it's terminating but still serving so
// that it can keep handling traffic during a rolling update. Requiring terminating keeps a nil serving condition,
// which the EndpointSlice mirroring controller always leaves unset, from overriding an explicit ready=false.
func EndpointCanReceiveTraffic(ep discoveryv1.Endpoint) bool {
	return EndpointIsReady(ep) || (EndpointIsServing(ep) && EndpointIsTerminating(ep))
}
