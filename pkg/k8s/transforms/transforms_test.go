package transforms

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	v1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/tools/cache"
)

func testMeta() metav1.ObjectMeta {
	return metav1.ObjectMeta{
		Name:            "obj",
		Namespace:       "ns",
		UID:             "uid-1",
		ResourceVersion: "42",
		Labels:          map[string]string{"app": "web"},
		Annotations: map[string]string{
			lastAppliedConfigAnnotation:  `{"big":"json"}`,
			"kube-router.io/service.dsr": "tunnel",
		},
		ManagedFields: []metav1.ManagedFieldsEntry{{Manager: "kubectl"}},
	}
}

func TestTransformPod(t *testing.T) {
	grace := int64(30)
	pod := &v1.Pod{
		ObjectMeta: testMeta(),
		Spec: v1.PodSpec{
			NodeName:                      "node-1",
			HostNetwork:                   true,
			TerminationGracePeriodSeconds: &grace,
			Containers: []v1.Container{{
				Name:  "web",
				Image: "nginx",
				Env:   []v1.EnvVar{{Name: "A", Value: "B"}},
				Ports: []v1.ContainerPort{{Name: "http", ContainerPort: 80, Protocol: v1.ProtocolTCP}},
			}},
			InitContainers: []v1.Container{{Name: "init"}},
			Volumes:        []v1.Volume{{Name: "data"}},
			Tolerations:    []v1.Toleration{{Key: "k"}},
		},
		Status: v1.PodStatus{
			Phase:      v1.PodRunning,
			HostIP:     "10.0.0.1",
			HostIPs:    []v1.HostIP{{IP: "10.0.0.1"}},
			PodIP:      "10.1.0.5",
			PodIPs:     []v1.PodIP{{IP: "10.1.0.5"}, {IP: "fd00::5"}},
			Conditions: []v1.PodCondition{{Type: v1.PodReady}},
			ContainerStatuses: []v1.ContainerStatus{{
				Name:        "web",
				ContainerID: "containerd://abc",
				Image:       "nginx",
			}},
		},
	}

	out, err := Transform(pod)
	require.NoError(t, err)
	got, ok := out.(*v1.Pod)
	require.True(t, ok)

	t.Run("keeps fields controllers read", func(t *testing.T) {
		assert.Equal(t, "obj", got.Name)
		assert.Equal(t, "ns", got.Namespace)
		assert.Equal(t, "42", got.ResourceVersion)
		assert.Equal(t, map[string]string{"app": "web"}, got.Labels)
		assert.True(t, got.Spec.HostNetwork)
		assert.Equal(t, "node-1", got.Spec.NodeName)
		require.NotNil(t, got.Spec.TerminationGracePeriodSeconds)
		assert.Equal(t, int64(30), *got.Spec.TerminationGracePeriodSeconds)
		require.Len(t, got.Spec.Containers, 1)
		assert.Equal(t, "web", got.Spec.Containers[0].Name)
		assert.Equal(t, pod.Spec.Containers[0].Ports, got.Spec.Containers[0].Ports)
		assert.Equal(t, v1.PodRunning, got.Status.Phase)
		assert.Equal(t, "10.0.0.1", got.Status.HostIP)
		assert.Equal(t, pod.Status.HostIPs, got.Status.HostIPs)
		assert.Equal(t, "10.1.0.5", got.Status.PodIP)
		assert.Equal(t, pod.Status.PodIPs, got.Status.PodIPs)
		require.Len(t, got.Status.ContainerStatuses, 1)
		assert.Equal(t, "containerd://abc", got.Status.ContainerStatuses[0].ContainerID)
	})

	t.Run("drops fields nothing reads", func(t *testing.T) {
		assert.Nil(t, got.Annotations)
		assert.Nil(t, got.ManagedFields)
		assert.Empty(t, got.Spec.Containers[0].Image)
		assert.Nil(t, got.Spec.Containers[0].Env)
		assert.Nil(t, got.Spec.InitContainers)
		assert.Nil(t, got.Spec.Volumes)
		assert.Nil(t, got.Spec.Tolerations)
		assert.Nil(t, got.Status.Conditions)
		assert.Empty(t, got.Status.ContainerStatuses[0].Image)
	})

	t.Run("idempotent", func(t *testing.T) {
		again, err := Transform(got)
		require.NoError(t, err)
		assert.Equal(t, got, again)
	})
}

func TestTransformPodWithoutContainerStatuses(t *testing.T) {
	out, err := Transform(&v1.Pod{ObjectMeta: testMeta()})
	require.NoError(t, err)
	got := out.(*v1.Pod)
	assert.Nil(t, got.Status.ContainerStatuses)
	assert.Empty(t, got.Spec.Containers)
}

func TestTransformNode(t *testing.T) {
	node := &v1.Node{
		ObjectMeta: testMeta(),
		Spec: v1.NodeSpec{
			PodCIDR:    "10.1.0.0/24",
			PodCIDRs:   []string{"10.1.0.0/24", "fd00::/64"},
			ProviderID: "aws:///us-east-1a/i-123",
		},
		Status: v1.NodeStatus{
			Addresses:       []v1.NodeAddress{{Type: v1.NodeInternalIP, Address: "10.0.0.1"}},
			Images:          []v1.ContainerImage{{Names: []string{"nginx"}}},
			Conditions:      []v1.NodeCondition{{Type: v1.NodeReady}},
			NodeInfo:        v1.NodeSystemInfo{KernelVersion: "6.1"},
			VolumesInUse:    []v1.UniqueVolumeName{"vol"},
			VolumesAttached: []v1.AttachedVolume{{Name: "vol"}},
		},
	}

	out, err := Transform(node)
	require.NoError(t, err)
	got := out.(*v1.Node)

	assert.Equal(t, map[string]string{"kube-router.io/service.dsr": "tunnel"}, got.Annotations)
	assert.Equal(t, map[string]string{"app": "web"}, got.Labels)
	assert.Nil(t, got.ManagedFields)
	assert.Equal(t, "10.1.0.0/24", got.Spec.PodCIDR)
	assert.Equal(t, []string{"10.1.0.0/24", "fd00::/64"}, got.Spec.PodCIDRs)
	assert.Equal(t, "aws:///us-east-1a/i-123", got.Spec.ProviderID)
	assert.Equal(t, []v1.NodeAddress{{Type: v1.NodeInternalIP, Address: "10.0.0.1"}}, got.Status.Addresses)
	assert.Nil(t, got.Status.Images)
	assert.Nil(t, got.Status.Conditions)
	assert.Nil(t, got.Status.VolumesInUse)
	assert.Nil(t, got.Status.VolumesAttached)
	assert.Equal(t, v1.NodeSystemInfo{}, got.Status.NodeInfo)
}

func TestTransformNamespace(t *testing.T) {
	ns := &v1.Namespace{
		ObjectMeta: testMeta(),
		Spec:       v1.NamespaceSpec{Finalizers: []v1.FinalizerName{v1.FinalizerKubernetes}},
		Status:     v1.NamespaceStatus{Phase: v1.NamespaceActive},
	}

	out, err := Transform(ns)
	require.NoError(t, err)
	got := out.(*v1.Namespace)

	assert.Equal(t, "obj", got.Name)
	assert.Equal(t, map[string]string{"app": "web"}, got.Labels)
	assert.Nil(t, got.Annotations)
	assert.Nil(t, got.ManagedFields)
	assert.Equal(t, v1.NamespaceSpec{}, got.Spec)
	assert.Equal(t, v1.NamespaceStatus{}, got.Status)
}

func TestTransformKeepsSpecOfOtherTypes(t *testing.T) {
	tests := []struct {
		name string
		obj  any
	}{
		{
			name: "service",
			obj: &v1.Service{
				ObjectMeta: testMeta(),
				Spec: v1.ServiceSpec{
					ClusterIP: "10.96.0.10",
					Ports:     []v1.ServicePort{{Port: 53, TargetPort: intstr.FromInt32(53)}},
				},
				Status: v1.ServiceStatus{LoadBalancer: v1.LoadBalancerStatus{
					Ingress: []v1.LoadBalancerIngress{{IP: "1.2.3.4"}},
				}},
			},
		},
		{
			name: "endpointslice",
			obj: &discoveryv1.EndpointSlice{
				ObjectMeta: testMeta(),
				Endpoints:  []discoveryv1.Endpoint{{Addresses: []string{"10.1.0.5"}}},
			},
		},
		{
			name: "networkpolicy",
			obj: &networkingv1.NetworkPolicy{
				ObjectMeta: testMeta(),
				Spec: networkingv1.NetworkPolicySpec{
					PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, err := Transform(tt.obj)
			require.NoError(t, err)

			got, err := metaOf(out)
			require.NoError(t, err)
			assert.Nil(t, got.ManagedFields)
			assert.Equal(t, map[string]string{"kube-router.io/service.dsr": "tunnel"}, got.Annotations)
			assert.Equal(t, map[string]string{"app": "web"}, got.Labels)
			assert.Same(t, tt.obj, out, "spec and status are kept as is")
		})
	}
}

func TestTransformDropsEmptiedAnnotations(t *testing.T) {
	svc := &v1.Service{ObjectMeta: metav1.ObjectMeta{
		Annotations: map[string]string{lastAppliedConfigAnnotation: "{}"},
	}}
	out, err := Transform(svc)
	require.NoError(t, err)
	assert.Nil(t, out.(*v1.Service).Annotations)
}

func TestTransformPassesThroughUnknownObjects(t *testing.T) {
	tombstone := cache.DeletedFinalStateUnknown{Key: "ns/obj"}
	out, err := Transform(tombstone)
	require.NoError(t, err)
	assert.Equal(t, tombstone, out)
}

func metaOf(obj any) (*metav1.ObjectMeta, error) {
	switch o := obj.(type) {
	case *v1.Service:
		return &o.ObjectMeta, nil
	case *discoveryv1.EndpointSlice:
		return &o.ObjectMeta, nil
	case *networkingv1.NetworkPolicy:
		return &o.ObjectMeta, nil
	}
	return nil, assert.AnError
}
