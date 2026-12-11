package indexers

import (
	discoveryv1 "k8s.io/api/discovery/v1"

	"github.com/cloudnativelabs/kube-router/v2/pkg/utils"
)

// ServiceNameIndex is the name for our custom index.
const ServiceNameIndex = "service-name"

// ServiceNameIndexFunc creates an index key based on an EndpointSlice's parent Service.
// The key is in the format "<namespace>/<service-name>".
//
// The Service name is resolved the same way the controllers resolve it (utils.ServiceNameforEndpointSlice): the
// kubernetes.io/service-name label when it is set, otherwise the owner reference or the generate name. This keeps a
// lookup by index in step with the controllers that map every EndpointSlice to its Service.
func ServiceNameIndexFunc(obj any) ([]string, error) {
	slice, ok := obj.(*discoveryv1.EndpointSlice)
	if !ok {
		return []string{}, nil
	}

	serviceName, err := utils.ServiceNameforEndpointSlice(slice)
	if err != nil {
		// This slice is not associated with a Service, so we can't index it.
		return []string{}, nil
	}

	return []string{ServiceNameKey(slice.Namespace, serviceName)}, nil
}

// ServiceNameKey returns the ServiceNameIndex key under which the EndpointSlices of a Service are indexed
func ServiceNameKey(namespace, serviceName string) string {
	return namespace + "/" + serviceName
}
