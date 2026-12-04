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

// EndpointIsReadyOrServing returns true when an EndpointSlice endpoint should receive service traffic.
//
// Unlike the legacy Endpoints API, EndpointSlices keep ready and not-ready endpoints in the same list, so
// consumers must inspect the endpoint conditions. An endpoint is usable when it is ready or when it is still
// serving, which allows terminating endpoints to keep serving traffic during a rolling update.
func EndpointIsReadyOrServing(ep discoveryv1.Endpoint) bool {
	return EndpointIsReady(ep) || EndpointIsServing(ep)
}
