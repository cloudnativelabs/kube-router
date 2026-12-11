// Package transforms trims objects before the shared informers cache them. Every kube-router instance watches
// cluster-wide resources, so fields it never reads (managedFields, last-applied annotations, pod volumes, ...) would
// otherwise be held in memory on every node.
package transforms

import (
	v1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/client-go/tools/cache"
)

// lastAppliedConfigAnnotation holds a full JSON copy of an object applied with "kubectl apply". It is never read by
// kube-router.
const lastAppliedConfigAnnotation = v1.LastAppliedConfigAnnotation

// Transform is a cache.TransformFunc for the shared informer factory. It must stay idempotent: client-go may pass
// objects through it more than once. Objects it does not know about are only stripped of managedFields and the
// last-applied annotation.
//
// The fields kept for each type are exactly those read by the controllers. When a controller starts reading a new
// field from an informer cache, it has to be kept here too.
func Transform(obj any) (any, error) {
	switch o := obj.(type) {
	case *v1.Pod:
		return trimPod(o), nil
	}
	stripMeta(obj)
	return obj, nil
}

var _ cache.TransformFunc = Transform

// stripMeta drops managedFields and the last-applied annotation from any Kubernetes object.
func stripMeta(obj any) {
	accessor, err := meta.Accessor(obj)
	if err != nil {
		return
	}
	accessor.SetManagedFields(nil)
	if annotations := accessor.GetAnnotations(); annotations != nil {
		if _, ok := annotations[lastAppliedConfigAnnotation]; ok {
			delete(annotations, lastAppliedConfigAnnotation)
			if len(annotations) == 0 {
				accessor.SetAnnotations(nil)
			}
		}
	}
}

// trimPod reduces a pod, in place, to the fields read by the network policy and service proxy controllers. Working
// in place, and reusing the container slices, keeps the transform from adding allocations to every watch event.
func trimPod(pod *v1.Pod) *v1.Pod {
	for i, c := range pod.Spec.Containers {
		pod.Spec.Containers[i] = v1.Container{Name: c.Name, Ports: c.Ports}
	}
	for i, cs := range pod.Status.ContainerStatuses {
		pod.Status.ContainerStatuses[i] = v1.ContainerStatus{Name: cs.Name, ContainerID: cs.ContainerID}
	}

	pod.Spec = v1.PodSpec{
		Containers:                    pod.Spec.Containers,
		HostNetwork:                   pod.Spec.HostNetwork,
		NodeName:                      pod.Spec.NodeName,
		TerminationGracePeriodSeconds: pod.Spec.TerminationGracePeriodSeconds,
	}
	pod.Status = v1.PodStatus{
		Phase:             pod.Status.Phase,
		HostIP:            pod.Status.HostIP,
		HostIPs:           pod.Status.HostIPs,
		PodIP:             pod.Status.PodIP,
		PodIPs:            pod.Status.PodIPs,
		ContainerStatuses: pod.Status.ContainerStatuses,
	}
	// No controller reads pod annotations.
	pod.Annotations = nil
	pod.ManagedFields = nil
	return pod
}
