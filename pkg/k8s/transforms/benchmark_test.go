package transforms

import (
	"fmt"
	"runtime"
	"strconv"
	"testing"

	v1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8sruntime "k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/serializer/json"
	"k8s.io/apimachinery/pkg/runtime/serializer/protobuf"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/cache"
)

// The benchmarks in this file measure what the informer changes cost and save, without a cluster:
//
//	go test -run '^$' -bench . -benchmem ./pkg/k8s/transforms/
//
// BenchmarkInformerCache reports, per object:
//   - retained-B/obj: heap still held once the object sits in an informer store (the memory impact)
//   - ns/op, B/op, allocs/op: CPU and garbage for decoding one watch event, with and without the transform
//
// BenchmarkDecodePodList compares decoding an initial pod list as JSON and as protobuf (the CPU impact of the client
// content type), and reports the payload size as wire-B.
//
// The fixtures model objects as a real API server returns them: pods owned by a ReplicaSet with server-side
// managedFields from the controller manager and the kubelet, and nodes with a typical image list.

const (
	benchPodCount  = 1000
	benchNodeCount = 200
	benchListPods  = 500
)

var (
	benchSink k8sruntime.Object

	jsonSerializer = json.NewSerializerWithOptions(json.DefaultMetaFactory, scheme.Scheme, scheme.Scheme,
		json.SerializerOptions{})
	protoSerializer = protobuf.NewSerializer(scheme.Scheme, scheme.Scheme)
	benchDecoder    = scheme.Codecs.UniversalDeserializer()
)

func BenchmarkInformerCache(b *testing.B) {
	kinds := []struct {
		name  string
		count int
		build func(i int) k8sruntime.Object
	}{
		{name: "Pod", count: benchPodCount, build: func(i int) k8sruntime.Object { return benchPod(i) }},
		{name: "Node", count: benchNodeCount, build: func(i int) k8sruntime.Object { return benchNode(i) }},
	}
	modes := []struct {
		name      string
		transform bool
	}{
		{name: "raw", transform: false},
		{name: "transformed", transform: true},
	}

	for _, kind := range kinds {
		encoded := make([][]byte, kind.count)
		for i := range encoded {
			encoded[i] = encode(b, protoSerializer, kind.build(i))
		}

		for _, mode := range modes {
			b.Run(kind.name+"/"+mode.name, func(b *testing.B) {
				retained := retainedBytesPerObject(b, encoded, mode.transform)

				// One iteration handles one watch event, so ns/op, B/op and allocs/op are all per object.
				b.ReportAllocs()
				i := 0
				for b.Loop() {
					benchSink = decodeEvent(b, encoded[i%len(encoded)], mode.transform)
					i++
				}
				b.ReportMetric(retained, "retained-B/obj")
			})
		}
	}
}

func BenchmarkDecodePodList(b *testing.B) {
	list := &v1.PodList{Items: make([]v1.Pod, benchListPods)}
	for i := range list.Items {
		list.Items[i] = *benchPod(i)
	}

	formats := []struct {
		name       string
		serializer k8sruntime.Serializer
	}{
		{name: "json", serializer: jsonSerializer},
		{name: "protobuf", serializer: protoSerializer},
	}
	for _, format := range formats {
		data := encode(b, format.serializer, list)
		b.Run(format.name, func(b *testing.B) {
			b.SetBytes(int64(len(data)))
			b.ReportAllocs()
			for b.Loop() {
				obj, _, err := benchDecoder.Decode(data, nil, nil)
				if err != nil {
					b.Fatalf("failed to decode pod list: %v", err)
				}
				benchSink = obj
			}
			b.ReportMetric(float64(len(data)), "wire-B")
		})
	}
}

// retainedBytesPerObject decodes every object into an informer store, the way a watch fills it, and returns how much
// heap the store keeps per object once garbage has been collected.
func retainedBytesPerObject(b *testing.B, encoded [][]byte, transform bool) float64 {
	b.Helper()
	var before, after runtime.MemStats

	runtime.GC()
	runtime.ReadMemStats(&before)

	store := cache.NewIndexer(cache.MetaNamespaceKeyFunc,
		cache.Indexers{cache.NamespaceIndex: cache.MetaNamespaceIndexFunc})
	for _, data := range encoded {
		if err := store.Add(decodeEvent(b, data, transform)); err != nil {
			b.Fatalf("failed to add object to store: %v", err)
		}
	}

	runtime.GC()
	runtime.ReadMemStats(&after)
	runtime.KeepAlive(store)

	return (float64(after.HeapAlloc) - float64(before.HeapAlloc)) / float64(len(encoded))
}

func decodeEvent(b *testing.B, data []byte, transform bool) k8sruntime.Object {
	b.Helper()
	obj, _, err := benchDecoder.Decode(data, nil, nil)
	if err != nil {
		b.Fatalf("failed to decode object: %v", err)
	}
	if !transform {
		return obj
	}
	out, err := Transform(obj)
	if err != nil {
		b.Fatalf("failed to transform object: %v", err)
	}
	return out.(k8sruntime.Object)
}

func encode(b *testing.B, serializer k8sruntime.Serializer, obj k8sruntime.Object) []byte {
	b.Helper()
	data, err := k8sruntime.Encode(scheme.Codecs.EncoderForVersion(serializer, v1.SchemeGroupVersion), obj)
	if err != nil {
		b.Fatalf("failed to encode object: %v", err)
	}
	return data
}

func managedFields(manager, subresource, fields string) metav1.ManagedFieldsEntry {
	ts := metav1.Unix(1700000000, 0)
	return metav1.ManagedFieldsEntry{
		Manager:     manager,
		Operation:   metav1.ManagedFieldsOperationUpdate,
		APIVersion:  "v1",
		Time:        &ts,
		FieldsType:  "FieldsV1",
		FieldsV1:    metav1.NewFieldsV1(fields),
		Subresource: subresource,
	}
}

const (
	podSpecFields = `{"f:metadata":{"f:annotations":{".":{},"f:checksum/config":{},` +
		`"f:prometheus.io/port":{},"f:prometheus.io/scrape":{}},"f:generateName":{},"f:labels":{".":{},"f:app":{},` +
		`"f:pod-template-hash":{},"f:tier":{},"f:version":{}},"f:ownerReferences":{".":{},` +
		`"k:{\"uid\":\"6f0e4c2a-1b7d-4c55-9a1e-2f3b4c5d6e7f\"}":{}}},"f:spec":{"f:containers":{` +
		`"k:{\"name\":\"app\"}":{".":{},"f:env":{".":{},"k:{\"name\":\"LOG_LEVEL\"}":{".":{},"f:name":{},"f:value":{}},` +
		`"k:{\"name\":\"POD_NAME\"}":{".":{},"f:name":{},"f:valueFrom":{".":{},"f:fieldRef":{}}}},"f:image":{},` +
		`"f:imagePullPolicy":{},"f:livenessProbe":{".":{},"f:failureThreshold":{},"f:httpGet":{".":{},"f:path":{},` +
		`"f:port":{},"f:scheme":{}},"f:periodSeconds":{},"f:successThreshold":{},"f:timeoutSeconds":{}},"f:name":{},` +
		`"f:ports":{".":{},"k:{\"containerPort\":8080,\"protocol\":\"TCP\"}":{".":{},"f:containerPort":{},` +
		`"f:name":{},"f:protocol":{}}},"f:readinessProbe":{".":{},"f:failureThreshold":{},"f:httpGet":{".":{},` +
		`"f:path":{},"f:port":{},"f:scheme":{}},"f:periodSeconds":{},"f:successThreshold":{},"f:timeoutSeconds":{}},` +
		`"f:resources":{".":{},"f:limits":{".":{},"f:memory":{}},"f:requests":{".":{},"f:cpu":{},"f:memory":{}}},` +
		`"f:terminationMessagePath":{},"f:terminationMessagePolicy":{},"f:volumeMounts":{".":{},` +
		`"k:{\"mountPath\":\"/etc/app\"}":{".":{},"f:mountPath":{},"f:name":{},"f:readOnly":{}}}}},` +
		`"f:dnsPolicy":{},"f:enableServiceLinks":{},"f:restartPolicy":{},"f:schedulerName":{},` +
		`"f:securityContext":{},"f:terminationGracePeriodSeconds":{},"f:volumes":{".":{},` +
		`"k:{\"name\":\"config\"}":{".":{},"f:configMap":{".":{},"f:defaultMode":{},"f:name":{}},"f:name":{}}}}}`
	podStatusFields = `{"f:status":{"f:conditions":{"k:{\"type\":\"ContainersReady\"}":{".":{},` +
		`"f:lastProbeTime":{},"f:lastTransitionTime":{},"f:status":{},"f:type":{}},"k:{\"type\":\"Initialized\"}":` +
		`{".":{},"f:lastProbeTime":{},"f:lastTransitionTime":{},"f:status":{},"f:type":{}},` +
		`"k:{\"type\":\"PodReadyToStartContainers\"}":{".":{},"f:lastProbeTime":{},"f:lastTransitionTime":{},` +
		`"f:status":{},"f:type":{}},"k:{\"type\":\"Ready\"}":{".":{},"f:lastProbeTime":{},"f:lastTransitionTime":{},` +
		`"f:status":{},"f:type":{}}},"f:containerStatuses":{},"f:hostIP":{},"f:hostIPs":{},"f:phase":{},` +
		`"f:podIP":{},"f:podIPs":{".":{},"k:{\"ip\":\"10.244.1.5\"}":{".":{},"f:ip":{}}},"f:startTime":{}}}`
	nodeStatusFields = `{"f:status":{"f:allocatable":{"f:cpu":{},"f:ephemeral-storage":{},"f:memory":{},` +
		`"f:pods":{}},"f:capacity":{"f:cpu":{},"f:ephemeral-storage":{},"f:memory":{},"f:pods":{}},` +
		`"f:conditions":{"k:{\"type\":\"DiskPressure\"}":{"f:lastHeartbeatTime":{}},"k:{\"type\":\"MemoryPressure\"}":` +
		`{"f:lastHeartbeatTime":{}},"k:{\"type\":\"PIDPressure\"}":{"f:lastHeartbeatTime":{}},` +
		`"k:{\"type\":\"Ready\"}":{"f:lastHeartbeatTime":{},"f:lastTransitionTime":{},"f:message":{},"f:reason":{},` +
		`"f:status":{}}},"f:images":{},"f:nodeInfo":{"f:bootID":{},"f:containerRuntimeVersion":{},` +
		`"f:kernelVersion":{},"f:kubeProxyVersion":{},"f:kubeletVersion":{},"f:osImage":{}}}}`
	nodeMetaFields = `{"f:metadata":{"f:annotations":{".":{},"f:node.alpha.kubernetes.io/ttl":{},` +
		`"f:volumes.kubernetes.io/controller-managed-attach-detach":{}},"f:labels":{".":{},` +
		`"f:beta.kubernetes.io/arch":{},"f:beta.kubernetes.io/os":{},"f:kubernetes.io/arch":{},` +
		`"f:kubernetes.io/hostname":{},"f:kubernetes.io/os":{},"f:node.kubernetes.io/instance-type":{},` +
		`"f:topology.kubernetes.io/region":{},"f:topology.kubernetes.io/zone":{}}},"f:spec":{"f:podCIDR":{},` +
		`"f:podCIDRs":{".":{},"v:\"10.244.1.0/24\"":{}},"f:providerID":{}}}`
)

func probe(path string) *v1.Probe {
	return &v1.Probe{
		ProbeHandler: v1.ProbeHandler{
			HTTPGet: &v1.HTTPGetAction{Path: path, Port: intstr.FromInt32(8080), Scheme: v1.URISchemeHTTP},
		},
		TimeoutSeconds: 1, PeriodSeconds: 10, SuccessThreshold: 1, FailureThreshold: 3,
	}
}

func benchContainer(name, image string) v1.Container {
	env := make([]v1.EnvVar, 0, 10)
	for i := range 8 {
		env = append(env, v1.EnvVar{Name: fmt.Sprintf("SETTING_%d", i), Value: fmt.Sprintf("value-%d", i)})
	}
	env = append(env, v1.EnvVar{Name: "POD_NAME", ValueFrom: &v1.EnvVarSource{
		FieldRef: &v1.ObjectFieldSelector{APIVersion: "v1", FieldPath: "metadata.name"},
	}})
	return v1.Container{
		Name:  name,
		Image: image,
		Env:   env,
		Ports: []v1.ContainerPort{{Name: "http", ContainerPort: 8080, Protocol: v1.ProtocolTCP}},
		Resources: v1.ResourceRequirements{
			Requests: v1.ResourceList{v1.ResourceCPU: resource.MustParse("100m"),
				v1.ResourceMemory: resource.MustParse("128Mi")},
			Limits: v1.ResourceList{v1.ResourceMemory: resource.MustParse("256Mi")},
		},
		VolumeMounts: []v1.VolumeMount{
			{Name: "config", MountPath: "/etc/app", ReadOnly: true},
			{Name: "kube-api-access", MountPath: "/var/run/secrets/kubernetes.io/serviceaccount", ReadOnly: true},
		},
		LivenessProbe:            probe("/healthz"),
		ReadinessProbe:           probe("/ready"),
		TerminationMessagePath:   "/dev/termination-log",
		TerminationMessagePolicy: v1.TerminationMessageReadFile,
		ImagePullPolicy:          v1.PullIfNotPresent,
	}
}

func benchContainerStatus(name, image string, i int) v1.ContainerStatus {
	started := true
	return v1.ContainerStatus{
		Name:         name,
		Ready:        true,
		Started:      &started,
		Image:        image,
		ImageID:      "registry.example.com/" + image + "@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		ContainerID:  fmt.Sprintf("containerd://%064x", i),
		State:        v1.ContainerState{Running: &v1.ContainerStateRunning{StartedAt: metav1.Unix(1700000000, 0)}},
		RestartCount: 0,
	}
}

func benchPod(i int) *v1.Pod {
	grace := int64(30)
	controller := true
	ip := fmt.Sprintf("10.244.%d.%d", i/250, i%250+1)
	podConditions := make([]v1.PodCondition, 0, 5)
	for _, t := range []v1.PodConditionType{"PodReadyToStartContainers", v1.PodInitialized, v1.PodReady,
		v1.ContainersReady, v1.PodScheduled} {
		podConditions = append(podConditions, v1.PodCondition{Type: t, Status: v1.ConditionTrue,
			LastTransitionTime: metav1.Unix(1700000000, 0)})
	}
	expiry := int64(3607)

	return &v1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:              fmt.Sprintf("web-7d9f8b6c5d-%05d", i),
			GenerateName:      "web-7d9f8b6c5d-",
			Namespace:         fmt.Sprintf("team-%d", i%20),
			UID:               "0c1d2e3f-4a5b-6c7d-8e9f-0a1b2c3d4e5f",
			ResourceVersion:   strconv.Itoa(100000 + i),
			CreationTimestamp: metav1.Unix(1700000000, 0),
			Labels: map[string]string{"app": "web", "pod-template-hash": "7d9f8b6c5d", "tier": "frontend",
				"version": "v1.2.3"},
			Annotations: map[string]string{"checksum/config": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15",
				"prometheus.io/port": "8080", "prometheus.io/scrape": "true"},
			OwnerReferences: []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "ReplicaSet",
				Name: "web-7d9f8b6c5d", UID: "6f0e4c2a-1b7d-4c55-9a1e-2f3b4c5d6e7f", Controller: &controller,
				BlockOwnerDeletion: &controller}},
			ManagedFields: []metav1.ManagedFieldsEntry{
				managedFields("kube-controller-manager", "", podSpecFields),
				managedFields("kubelet", "status", podStatusFields),
			},
		},
		Spec: v1.PodSpec{
			Containers: []v1.Container{benchContainer("app", "example/web:1.2.3"),
				benchContainer("sidecar", "example/proxy:2.0.0")},
			Volumes: []v1.Volume{
				{Name: "config", VolumeSource: v1.VolumeSource{ConfigMap: &v1.ConfigMapVolumeSource{
					LocalObjectReference: v1.LocalObjectReference{Name: "web-config"}}}},
				{Name: "kube-api-access", VolumeSource: v1.VolumeSource{Projected: &v1.ProjectedVolumeSource{
					Sources: []v1.VolumeProjection{
						{ServiceAccountToken: &v1.ServiceAccountTokenProjection{Path: "token",
							ExpirationSeconds: &expiry}},
						{ConfigMap: &v1.ConfigMapProjection{LocalObjectReference: v1.LocalObjectReference{
							Name: "kube-root-ca.crt"}, Items: []v1.KeyToPath{{Key: "ca.crt", Path: "ca.crt"}}}},
						{DownwardAPI: &v1.DownwardAPIProjection{Items: []v1.DownwardAPIVolumeFile{{
							Path: "namespace", FieldRef: &v1.ObjectFieldSelector{APIVersion: "v1",
								FieldPath: "metadata.namespace"}}}}},
					}}}},
			},
			RestartPolicy:                 v1.RestartPolicyAlways,
			TerminationGracePeriodSeconds: &grace,
			DNSPolicy:                     v1.DNSClusterFirst,
			ServiceAccountName:            "default",
			NodeName:                      fmt.Sprintf("node-%d", i%benchNodeCount),
			SchedulerName:                 "default-scheduler",
			Tolerations: []v1.Toleration{
				{Key: "node.kubernetes.io/not-ready", Operator: v1.TolerationOpExists,
					Effect: v1.TaintEffectNoExecute, TolerationSeconds: &grace},
				{Key: "node.kubernetes.io/unreachable", Operator: v1.TolerationOpExists,
					Effect: v1.TaintEffectNoExecute, TolerationSeconds: &grace},
			},
		},
		Status: v1.PodStatus{
			Phase:      v1.PodRunning,
			Conditions: podConditions,
			HostIP:     fmt.Sprintf("192.168.0.%d", i%benchNodeCount+1),
			HostIPs:    []v1.HostIP{{IP: fmt.Sprintf("192.168.0.%d", i%benchNodeCount+1)}},
			PodIP:      ip,
			PodIPs:     []v1.PodIP{{IP: ip}},
			StartTime:  &metav1.Time{},
			QOSClass:   v1.PodQOSBurstable,
			ContainerStatuses: []v1.ContainerStatus{benchContainerStatus("app", "example/web:1.2.3", i),
				benchContainerStatus("sidecar", "example/proxy:2.0.0", i)},
		},
	}
}

func benchNode(i int) *v1.Node {
	const imageCount = 50
	images := make([]v1.ContainerImage, imageCount)
	for j := range images {
		images[j] = v1.ContainerImage{
			Names: []string{
				fmt.Sprintf("registry.example.com/team/image-%d@sha256:%064x", j, j),
				fmt.Sprintf("registry.example.com/team/image-%d:v1.%d.0", j, j),
			},
			SizeBytes: int64(50_000_000 + j),
		}
	}
	nodeConditions := make([]v1.NodeCondition, 0, 4)
	for _, t := range []v1.NodeConditionType{v1.NodeMemoryPressure, v1.NodeDiskPressure, v1.NodePIDPressure,
		v1.NodeReady} {
		nodeConditions = append(nodeConditions, v1.NodeCondition{Type: t, Status: v1.ConditionFalse,
			LastHeartbeatTime: metav1.Unix(1700000000, 0), LastTransitionTime: metav1.Unix(1700000000, 0),
			Reason: "KubeletHasSufficientResources", Message: "kubelet has sufficient resources available"})
	}
	resources := v1.ResourceList{v1.ResourceCPU: resource.MustParse("8"),
		v1.ResourceMemory: resource.MustParse("32Gi"), v1.ResourcePods: resource.MustParse("110"),
		v1.ResourceEphemeralStorage: resource.MustParse("100Gi")}
	name := fmt.Sprintf("node-%d", i)
	podCIDR := fmt.Sprintf("10.244.%d.0/24", i)

	return &v1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name:            name,
			UID:             "1a2b3c4d-5e6f-7a8b-9c0d-1e2f3a4b5c6d",
			ResourceVersion: strconv.Itoa(200000 + i),
			Labels: map[string]string{"beta.kubernetes.io/arch": "amd64", "beta.kubernetes.io/os": "linux",
				"kubernetes.io/arch": "amd64", "kubernetes.io/hostname": name, "kubernetes.io/os": "linux",
				"node.kubernetes.io/instance-type": "m5.2xlarge", "topology.kubernetes.io/region": "us-east-1",
				"topology.kubernetes.io/zone": "us-east-1a"},
			Annotations: map[string]string{"node.alpha.kubernetes.io/ttl": "0",
				"volumes.kubernetes.io/controller-managed-attach-detach": "true",
				"kube-router.io/node.asn":                                "64512"},
			ManagedFields: []metav1.ManagedFieldsEntry{
				managedFields("kubelet", "", nodeMetaFields),
				managedFields("kube-controller-manager", "", nodeMetaFields),
				managedFields("kubelet", "status", nodeStatusFields),
			},
		},
		Spec: v1.NodeSpec{PodCIDR: podCIDR, PodCIDRs: []string{podCIDR},
			ProviderID: fmt.Sprintf("aws:///us-east-1a/i-%017x", i)},
		Status: v1.NodeStatus{
			Capacity:    resources,
			Allocatable: resources,
			Conditions:  nodeConditions,
			Addresses: []v1.NodeAddress{{Type: v1.NodeInternalIP, Address: fmt.Sprintf("192.168.0.%d", i+1)},
				{Type: v1.NodeHostName, Address: name}},
			NodeInfo: v1.NodeSystemInfo{MachineID: fmt.Sprintf("%032x", i), SystemUUID: fmt.Sprintf("%032x", i),
				BootID: fmt.Sprintf("%032x", i), KernelVersion: "6.1.0-18-amd64",
				OSImage: "Debian GNU/Linux 12 (bookworm)", ContainerRuntimeVersion: "containerd://1.7.13",
				KubeletVersion: "v1.34.2", OperatingSystem: "linux", Architecture: "amd64"},
			Images: images,
		},
	}
}
