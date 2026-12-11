// Package transforms trims objects before the shared informers cache them. Every kube-router instance watches
// cluster-wide resources, so fields it never reads (managedFields, last-applied annotations, ...) would otherwise be
// held in memory on every node.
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
// objects through it more than once. It strips managedFields and the last-applied annotation from every object.
func Transform(obj any) (any, error) {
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
