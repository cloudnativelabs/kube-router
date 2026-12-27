package lballoc

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloudnativelabs/kube-router/v2/pkg/options"
	"github.com/cloudnativelabs/kube-router/v2/pkg/svcip"
	"github.com/stretchr/testify/assert"
	v1core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/tools/leaderelection/resourcelock"
)

const (
	testName         = "falafel"
	testDefaultClass = "default"
)

func TestGetNamespace(t *testing.T) {
	errExp := error(nil)
	t.Setenv("POD_NAMESPACE", testName)
	ns, err := getNamespace()
	if ns != testName {
		t.Fatalf("expected %s, got %s", testName, ns)
	}
	if err != errExp {
		t.Fatalf("expected %s, got %s", errExp, err)
	}
}

func TestGetNamespaceFail(t *testing.T) {
	nsExp := ""
	errExp := errors.New("unable to get namespace from kubernetes environment or $POD_NAMESPACE")
	ns, err := getNamespace()
	if ns != nsExp {
		t.Fatalf("expected \"%s\", got %s", nsExp, ns)
	}
	if err.Error() != errExp.Error() {
		t.Fatalf("expected %s, got %s", errExp, err)
	}
}

func TestGetPodName(t *testing.T) {
	errExp := error(nil)
	t.Setenv("POD_NAME", testName)
	name, err := getPodname()
	if name != testName {
		t.Fatalf("expected %s, got %s", testName, name)
	}
	if err != errExp {
		t.Fatalf("expected %s, got %s", errExp, err)
	}
}

func TestGetPodNameFail(t *testing.T) {
	nameExp := ""
	errExp := errors.New("unable to get pod name from $POD_NAME")
	name, err := getPodname()
	if name != nameExp {
		t.Fatalf("expected \"%s\", got %s", nameExp, name)
	}
	if err.Error() != errExp.Error() {
		t.Fatalf("expected %s, got %s", errExp, err)
	}
}

func TestIPRangesEmpty(t *testing.T) {
	lenExp := 0
	ipExp := net.IP(nil)
	errExp := errors.New("no IPs left to allocate")
	allocated := make([]net.IP, 0)
	ir := newipRanges(nil)

	l := ir.Len()
	if l != lenExp {
		t.Fatalf("expected %d, got %d", lenExp, l)
	}

	ip, err := ir.getNextFreeIP(allocated)
	if ip != nil {
		t.Fatalf("expected %s, got %s", ipExp, ip)
	}
	if err.Error() != errExp.Error() {
		t.Fatalf("expected %s, got %s", errExp, err)
	}
}

func TestIPRange(t *testing.T) {
	lenExp := 1
	ipExp := net.ParseIP("ffff::")
	onesExp := 128
	bitsExp := 128
	errExp := errors.New("no IPs left to allocate")
	containsExp := true
	allocated := make([]net.IP, 0)

	_, ipnet, err := net.ParseCIDR("ffff::/128")
	if err != nil {
		t.Fatalf("expected %s, got %s", error(nil), err)
	}
	ipnets := append([]net.IPNet(nil), *ipnet)
	ir := newipRanges(ipnets)

	l := ir.Len()
	if l != lenExp {
		t.Fatalf("expected %d, got %d", lenExp, l)
	}

	if !ir.ipRanges[0].IP.Equal(ipExp) {
		t.Fatalf("expected %s, got %s", ipExp, ir.ipRanges[0].IP)
	}
	ones, bits := ir.ipRanges[0].Mask.Size()
	if ones != onesExp {
		t.Fatalf("expected %d, got %d", onesExp, ones)
	}
	if bits != bitsExp {
		t.Fatalf("expected %d, got %d", bitsExp, bits)
	}

	ip, err := ir.getNextFreeIP(allocated)
	if !ip.Equal(ipExp) {
		t.Fatalf("expected %s, got %s", ipExp, ip)
	}
	if err != nil {
		t.Fatalf("expected %s, got %s", error(nil), err)
	}

	allocated = append(allocated, ip)

	ip, err = ir.getNextFreeIP(allocated)
	if ip != nil {
		t.Fatalf("expected %s, got %s", net.IP(nil), ip)
	}
	if err.Error() != errExp.Error() {
		t.Fatalf("expected %s, got %s", errExp, err)
	}

	contains := ir.Contains(ipExp)
	if contains != containsExp {
		t.Fatalf("expected %t, got %t", containsExp, contains)
	}
}

func TestGetIPFamilies(t *testing.T) {
	v4Exp := true
	v6Exp := true

	families := append([]v1core.IPFamily{}, v1core.IPv4Protocol, v1core.IPv6Protocol)

	v4, v6 := getIPFamilies(families)

	if v4 != v4Exp {
		t.Fatalf("expected %t, got %t", v4Exp, v4)
	}

	if v6 != v6Exp {
		t.Fatalf("expected %t, got %t", v6Exp, v6)
	}

}

func makeTestService() v1core.Service {
	svc := v1core.Service{
		Spec: v1core.ServiceSpec{
			Type: v1core.ServiceTypeLoadBalancer,
		},
	}
	svc.Name = testName
	svc.Namespace = "tahini"
	svc.Spec.LoadBalancerClass = nil
	svc.Spec.IPFamilies = append([]v1core.IPFamily{}, v1core.IPv4Protocol, v1core.IPv6Protocol)

	return svc
}

func TestGetCurrentIngressFamilies(t *testing.T) {
	svc := makeTestService()
	for _, tip := range []string{"ffff::", "127.127.127.127"} {
		ing := v1core.LoadBalancerIngress{
			IP: tip,
		}
		svc.Status.LoadBalancer.Ingress = append(svc.Status.LoadBalancer.Ingress, ing)
	}

	expV4 := true
	expV6 := true
	v4, v6 := getCurrentIngressFamilies(&svc)
	if expV4 != v4 {
		t.Fatalf("expected %t, got %t", expV4, v4)
	}
	if expV6 != v6 {
		t.Fatalf("expected %t, got %t", expV6, v6)
	}

}

func TestCheckIngress(t *testing.T) {
	svc := makeTestService()

	check := checkIngress(&svc)
	if !check {
		t.Fatalf("expected %t, got %t", true, check)
	}

	v6Ingress := v1core.LoadBalancerIngress{
		IP: "ffff::",
	}
	svc.Status.LoadBalancer.Ingress = append(svc.Status.LoadBalancer.Ingress, v6Ingress)

	check = checkIngress(&svc)
	if !check {
		t.Fatalf("expected %t, got %t", true, check)
	}

	v4Ingress := v1core.LoadBalancerIngress{
		IP: "127.127.127.127",
	}
	svc.Status.LoadBalancer.Ingress = append(svc.Status.LoadBalancer.Ingress, v4Ingress)

	check = checkIngress(&svc)
	if check {
		t.Fatalf("expected %t, got %t", false, check)
	}
}

func TestCheckClass(t *testing.T) {
	lbc := &LoadBalancerController{
		isDefault: true,
	}

	svc := makeTestService()
	svc.Spec.LoadBalancerClass = nil

	check := lbc.checkClass(&svc)
	if !check {
		t.Fatalf("expected %t, got %t", true, check)
	}

	lbc.isDefault = false
	check = lbc.checkClass(&svc)
	if check {
		t.Fatalf("expected %t, got %t", false, check)
	}

	cls := ""
	svc.Spec.LoadBalancerClass = &cls
	check = lbc.checkClass(&svc)
	if check {
		t.Fatalf("expected %t, got %t", false, check)
	}

	cls = testDefaultClass
	svc.Spec.LoadBalancerClass = &cls
	check = lbc.checkClass(&svc)
	if check {
		t.Fatalf("expected %t, got %t", false, check)
	}

	cls = loadBalancerClassName
	svc.Spec.LoadBalancerClass = &cls
	check = lbc.checkClass(&svc)
	if !check {
		t.Fatalf("expected %t, got %t", true, check)
	}

	lbc.isDefault = true

	cls = ""
	svc.Spec.LoadBalancerClass = &cls
	check = lbc.checkClass(&svc)
	if !check {
		t.Fatalf("expected %t, got %t", true, check)
	}

	cls = testDefaultClass
	svc.Spec.LoadBalancerClass = &cls
	check = lbc.checkClass(&svc)
	if !check {
		t.Fatalf("expected %t, got %t", true, check)
	}

	cls = loadBalancerClassName
	svc.Spec.LoadBalancerClass = &cls
	check = lbc.checkClass(&svc)
	if !check {
		t.Fatalf("expected %t, got %t", true, check)
	}

	cls = testName
	svc.Spec.LoadBalancerClass = &cls
	check = lbc.checkClass(&svc)
	if check {
		t.Fatalf("expected %t, got %t", false, check)
	}

}

func TestShouldAllocate(t *testing.T) {
	lbc := &LoadBalancerController{
		isDefault: true,
	}

	svc := makeTestService()

	check := lbc.shouldAllocate(&svc)
	if !check {
		t.Fatalf("expected %t, got %t", true, check)
	}

	svc.Spec.Type = v1core.ServiceTypeExternalName
	check = lbc.shouldAllocate(&svc)
	if check {
		t.Fatalf("expected %t, got %t", false, check)
	}
	svc.Spec.Type = v1core.ServiceTypeLoadBalancer

	cls := testName
	svc.Spec.LoadBalancerClass = &cls
	check = lbc.shouldAllocate(&svc)
	if check {
		t.Fatalf("expected %t, got %t", false, check)
	}
	svc.Spec.LoadBalancerClass = nil

	svc.Spec.IPFamilies = append([]v1core.IPFamily{}, v1core.IPv4Protocol)
	ingress := v1core.LoadBalancerIngress{
		IP: "127.127.127.127",
	}
	svc.Status.LoadBalancer.Ingress = append([]v1core.LoadBalancerIngress{}, ingress)
	check = lbc.shouldAllocate(&svc)
	if check {
		t.Fatalf("expected %t, got %t", false, check)
	}

	ingress = v1core.LoadBalancerIngress{
		IP: "ffff::",
	}
	svc.Status.LoadBalancer.Ingress = append([]v1core.LoadBalancerIngress{}, ingress)
	check = lbc.shouldAllocate(&svc)
	if !check {
		t.Fatalf("expected %t, got %t", true, check)
	}

}

type mockIndexer struct {
	cache.FakeCustomStore
	objects []any
}

func (mi *mockIndexer) Index(_ string, _ any) ([]any, error) {
	return nil, errors.New("unsupported")
}

func (mi *mockIndexer) IndexKeys(_, _ string) ([]string, error) {
	return nil, errors.New("unsupported")
}

func (mi *mockIndexer) ListIndexFuncValues(_ string) []string {
	return nil
}

func (mi *mockIndexer) ByIndex(_, _ string) ([]any, error) {
	return nil, errors.New("unsupported")
}

func (mi *mockIndexer) GetIndexers() cache.Indexers {
	return nil
}

func (mi *mockIndexer) AddIndexers(_ cache.Indexers) error {
	return errors.New("unsupported")
}

func (mi *mockIndexer) List() []any {
	return mi.objects
}

func (mi *mockIndexer) Bookmark(_ string) {}

func (mi *mockIndexer) LastStoreSyncResourceVersion() string {
	return ""
}

func newMockIndexer(objects ...any) *mockIndexer {
	mi := &mockIndexer{
		objects: make([]any, 0),
	}
	mi.objects = append(mi.objects, objects...)
	return mi
}

func TestWalkServices(t *testing.T) {
	svc1 := makeTestService()
	svc2 := true
	mi := newMockIndexer(svc1, svc2)
	addChan := make(chan v1core.Service, 2)
	lbc := &LoadBalancerController{
		svcLister: mi,
		addChan:   addChan,
	}

	lbc.walkServices()
	close(lbc.addChan)

	out := make([]v1core.Service, 1)
	for svc := range lbc.addChan {
		out = append(out, svc)
	}

	l := 1
	lenExp := 1
	if len(out) != lenExp {
		t.Fatalf("expected %d, got %d", lenExp, l)
	}
}

func makeIPRanges(ips ...string) (ir4, ir6 *ipRanges) {
	var v4, v6 []net.IPNet
	for _, sip := range ips {
		_, ipn, _ := net.ParseCIDR(sip)
		if ipn == nil {
			continue
		}
		if ipn.IP.To4() != nil {
			v4 = append(v4, *ipn)
		} else {
			v6 = append(v6, *ipn)
		}
	}
	ir4 = newipRanges(v4)
	ir6 = newipRanges(v6)
	return ir4, ir6
}

func TestCanAllocate(t *testing.T) {
	ir4, ir6 := makeIPRanges("127.127.127.127/32", "ffff::/32")
	lbc := &LoadBalancerController{
		ipv4Ranges: ir4,
		ipv6Ranges: ir6,
	}
	ippol := v1core.IPFamilyPolicy("RequireDualStack")
	svc := makeTestService()
	svc.Spec.IPFamilyPolicy = &ippol

	err := lbc.canAllocate(svc)
	if err != nil {
		t.Fatalf("expected %v, got %s", nil, err)
	}

	lbc.ipv4Ranges = newipRanges(nil)
	errExp := errors.New("IPv4 address required, but no IPv4 ranges available")
	err = lbc.canAllocate(svc)
	if err.Error() != errExp.Error() {
		t.Fatalf("expected %s, got %s", errExp, err)
	}

	lbc.ipv4Ranges = ir4
	lbc.ipv6Ranges = newipRanges(nil)
	errExp = errors.New("IPv6 address required, but no IPv6 ranges available")
	err = lbc.canAllocate(svc)
	if err.Error() != errExp.Error() {
		t.Fatalf("expected %s, got %s", errExp, err)
	}

	ippol = v1core.IPFamilyPolicy("PreferDualStack")
	svc.Spec.IPFamilyPolicy = &ippol
	svc.Spec.IPFamilies = append([]v1core.IPFamily{}, v1core.IPv4Protocol)
	err = lbc.canAllocate(svc)
	if err != nil {
		t.Fatalf("expected %v, got %s", nil, err)
	}

	svc.Spec.IPFamilies = append([]v1core.IPFamily{}, v1core.IPv6Protocol)
	err = lbc.canAllocate(svc)
	errExp = errors.New("no IPv6 ranges specified")
	if err.Error() != errExp.Error() {
		t.Fatalf("expected %s, got %s", errExp, err)
	}

	lbc.ipv4Ranges = newipRanges(nil)
	lbc.ipv6Ranges = ir6
	svc.Spec.IPFamilies = append([]v1core.IPFamily{}, v1core.IPv4Protocol)
	err = lbc.canAllocate(svc)
	errExp = errors.New("no IPv4 ranges specified")
	if err.Error() != errExp.Error() {
		t.Fatalf("expected %s, got %s", errExp, err)
	}

	lbc.ipv6Ranges = newipRanges(nil)
	err = lbc.canAllocate(svc)
	errExp = errors.New("no IPv4 ranges specified")
	if err.Error() != errExp.Error() {
		t.Fatalf("expected %s, got %s", errExp, err)
	}
}

func TestCanAllocateRequireDualStackWithExistingIngress(t *testing.T) {
	tests := []struct {
		name     string
		existing string
		ipRange  string
		wantErr  string
	}{
		{name: "has IPv4, only an IPv6 range", existing: "10.0.0.1", ipRange: "fd00::1/128"},
		{name: "has IPv6, only an IPv4 range", existing: "fd00::1", ipRange: "10.0.0.1/32"},
		{
			name:     "missing family has no range",
			existing: "10.0.0.1",
			ipRange:  "10.0.0.0/29",
			wantErr:  "IPv6 address required, but no IPv6 ranges available",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			svc := makeTestService()
			policy := v1core.IPFamilyPolicyRequireDualStack
			svc.Spec.IPFamilyPolicy = &policy
			appendIngressIP(&svc, net.ParseIP(tt.existing))
			ir4, ir6 := makeIPRanges(tt.ipRange)
			lbc := &LoadBalancerController{ipv4Ranges: ir4, ipv6Ranges: ir6}

			err := lbc.canAllocate(svc)
			if tt.wantErr == "" {
				assert.NoError(t, err)
			} else {
				assert.EqualError(t, err, tt.wantErr)
			}
		})
	}
}

func TestGetIPsFromService(t *testing.T) {
	svc := makeTestService()
	ir4, ir6 := makeIPRanges("127.127.127.127/32", "ffff::/32")
	lbc := &LoadBalancerController{
		ipv4Ranges: ir4,
		ipv6Ranges: ir6,
	}

	svc.Spec.ExternalIPs = append([]string{}, "falafel", "127.127.127.127")
	for _, is := range []string{"ffff::", "aaaa::", "tahini"} {
		ing := v1core.LoadBalancerIngress{
			IP: is,
		}
		svc.Status.LoadBalancer.Ingress = append(svc.Status.LoadBalancer.Ingress, ing)
	}

	addresses4, addresses6 := lbc.getIPsFromService(&svc)
	l4Exp := 1
	l6Exp := 1
	l4 := len(addresses4)
	l6 := len(addresses6)
	if l4 != l4Exp {
		t.Fatalf("expected %d, got %d", l4Exp, l4)
	}
	if l6 != l6Exp {
		t.Fatalf("expected %d, got %d", l6Exp, l6)
	}
}

func TestGetAllocatedIPs(t *testing.T) {
	svcExt := makeTestService()
	svcExt.Spec.ExternalIPs = append([]string{}, "ffff::", "kaka", "255.255.255.255")
	svcLB := makeTestService()
	for _, is := range []string{"aaaa::", "127.127.127.127"} {
		ing := v1core.LoadBalancerIngress{
			IP: is,
		}
		svcLB.Status.LoadBalancer.Ingress = append(svcLB.Status.LoadBalancer.Ingress, ing)
	}

	mi := newMockIndexer(&svcExt, &svcLB, 1234)
	ir4, ir6 := makeIPRanges("127.127.127.127/32", "ffff::/32")
	lbc := &LoadBalancerController{
		ipv4Ranges: ir4,
		ipv6Ranges: ir6,
		svcLister:  mi,
	}

	allocated4, allocated6 := lbc.getAllocatedIPs()

	l4Exp := 1
	l4 := len(allocated4)
	if l4 != l4Exp {
		t.Fatalf("expected %d, got %d", l4Exp, l4)
	}

	l6Exp := 1
	l6 := len(allocated6)
	if l6 != l6Exp {
		t.Fatalf("expected %d, got %d", l6Exp, l6)
	}
}

func TestAppendIngressIP(t *testing.T) {
	svc := makeTestService()
	ip := net.ParseIP("127.127.127.127")
	appendIngressIP(&svc, ip)

	ilExp := 1
	il := len(svc.Status.LoadBalancer.Ingress)
	if ilExp != il {
		t.Fatalf("expected %d, got %d", ilExp, il)
	}

	ipExp := "127.127.127.127"
	if ipExp != svc.Status.LoadBalancer.Ingress[0].IP {
		t.Fatalf("expected %s, got %s", ipExp, svc.Status.LoadBalancer.Ingress[0].IP)
	}
}

func TestAllocateService(t *testing.T) {
	mlbc := &LoadBalancerController{
		clientset:  fake.NewSimpleClientset(),
		unitTestWG: &sync.WaitGroup{},
	}
	ir4, ir6 := makeIPRanges("127.127.127.127/30", "ffff::/80")
	mlbc.ipv4Ranges = ir4
	mlbc.ipv6Ranges = ir6
	mi := newMockIndexer()
	mlbc.svcLister = mi
	svc := makeTestService()

	err := mlbc.allocateService(&svc)
	if err != nil {
		t.Fatalf("expected %v, got %s", nil, err)
	}

	mlbc.unitTestWG.Wait()
	svc = makeTestService()
	mlbc.ipv4Ranges = newipRanges(nil)
	fp := v1core.IPFamilyPolicyRequireDualStack
	svc.Spec.IPFamilyPolicy = &fp
	err = mlbc.allocateService(&svc)
	errExp := "unable to allocate dual-stack addresses: IPv4: no IPs left to allocate"
	if errExp != err.Error() {
		t.Fatalf("expected %s, got %s", errExp, err)
	}

	mlbc.ipv4Ranges = ir4
	mlbc.ipv6Ranges = newipRanges(nil)
	err = mlbc.allocateService(&svc)
	errExp = "unable to allocate dual-stack addresses: IPv6: no IPs left to allocate"
	if errExp != err.Error() {
		t.Fatalf("expected %s, got %s", errExp, err)
	}

	mlbc.ipv4Ranges = newipRanges(nil)
	fp = v1core.IPFamilyPolicyPreferDualStack
	svc.Spec.IPFamilyPolicy = &fp
	err = mlbc.allocateService(&svc)
	errExp = "unable to allocate address: IPv4: no IPs left to allocate\nIPv6: no IPs left to allocate"
	if errExp != err.Error() {
		t.Fatalf("expected %s, got %s", errExp, err)
	}

}

// TestAllocateServiceAlreadyAllocated covers the case where a service already has all
// requested ingress IPs and no allocation is needed. Before the early-return guard in
// allocateService, this path would fall through to the error check with nil IPs and nil
// errors, producing a spurious error (or panic).
func TestAllocateServiceAlreadyAllocated(t *testing.T) {
	mlbc := &LoadBalancerController{
		clientset:  fake.NewSimpleClientset(),
		unitTestWG: &sync.WaitGroup{},
	}
	ir4, ir6 := makeIPRanges("127.127.127.127/30", "ffff::/80")
	mlbc.ipv4Ranges = ir4
	mlbc.ipv6Ranges = ir6
	mi := newMockIndexer()
	mlbc.svcLister = mi

	svc := makeTestService()
	// Give the service existing ingress IPs for both families so that
	// allocateService has nothing to allocate.
	appendIngressIP(&svc, net.ParseIP("127.127.127.127"))
	appendIngressIP(&svc, net.ParseIP("ffff::1"))

	err := mlbc.allocateService(&svc)
	if err != nil {
		t.Fatalf("expected nil error when service already has all IPs, got: %s", err)
	}
}

// testInformers satisfies the package's Informers interface for tests that drive the constructor directly.
type testInformers struct {
	services cache.SharedIndexInformer
}

func (t testInformers) Services() cache.SharedIndexInformer { return t.services }

type mockInformer struct {
}

func (mf *mockInformer) GetIndexer() cache.Indexer {
	return newMockIndexer()
}

func (mf *mockInformer) AddIndexers(_ cache.Indexers) error {
	return nil
}

func (mf *mockInformer) AddEventHandler(_ cache.ResourceEventHandler) (cache.ResourceEventHandlerRegistration, error) {
	return nil, nil
}

func (mf *mockInformer) AddEventHandlerWithResyncPeriod(_ cache.ResourceEventHandler, _ time.Duration) (cache.ResourceEventHandlerRegistration, error) {
	return nil, nil
}

func (mf *mockInformer) AddEventHandlerWithOptions(_ cache.ResourceEventHandler, _ cache.HandlerOptions) (cache.ResourceEventHandlerRegistration, error) {
	return nil, nil
}

func (mf *mockInformer) RemoveEventHandler(_ cache.ResourceEventHandlerRegistration) error {
	return nil
}

func (mf *mockInformer) GetStore() cache.Store {
	return nil
}

func (mf *mockInformer) GetController() cache.Controller {
	return nil
}

func (mf *mockInformer) Run(_ <-chan struct{}) {
}

func (mf *mockInformer) RunWithContext(_ context.Context) {
}

func (mf *mockInformer) HasSynced() bool {
	return false
}

// mockDoneChecker is a minimal cache.DoneChecker implementation used by the
// mockInformer to satisfy the SharedInformer interface introduced in
// client-go v0.36. The channel is closed up-front so callers waiting on
// Done() unblock immediately, matching the previous "no actual sync" semantics
// of the surrounding tests.
type mockDoneChecker struct {
	done chan struct{}
}

func newMockDoneChecker() *mockDoneChecker {
	ch := make(chan struct{})
	close(ch)
	return &mockDoneChecker{done: ch}
}

func (m *mockDoneChecker) Name() string          { return "mockInformer" }
func (m *mockDoneChecker) Done() <-chan struct{} { return m.done }

func (mf *mockInformer) HasSyncedChecker() cache.DoneChecker {
	return newMockDoneChecker()
}

func (mf *mockInformer) LastSyncResourceVersion() string {
	return ""
}

func (mf *mockInformer) SetWatchErrorHandler(_ cache.WatchErrorHandler) error {
	return nil
}

func (mf *mockInformer) SetWatchErrorHandlerWithContext(_ cache.WatchErrorHandlerWithContext) error {
	return nil
}

func (mf *mockInformer) SetTransform(_ cache.TransformFunc) error {
	return nil
}

func (mf *mockInformer) IsStopped() bool {
	return false
}

func TestNewLoadBalancerController(t *testing.T) {
	t.Setenv("POD_NAMESPACE", testName)
	t.Setenv("POD_NAME", testName)

	mf := &mockInformer{}
	config := &options.KubeRouterConfig{
		LoadBalancerCIDRs: []string{"127.127.127.127/30", "ffff::/80"},
		EnableIPv4:        true,
		EnableIPv6:        true,
	}
	fs := fake.NewSimpleClientset()

	validator, validatorErr := svcip.NewValidator(svcip.Config{
		LoadBalancerCIDRs: config.LoadBalancerCIDRs,
		ClusterIPCIDRs:    []string{"10.96.0.0/12", "fd00::/112"},
		EnableIPv4:        config.EnableIPv4,
		EnableIPv6:        config.EnableIPv6,
	})
	if validatorErr != nil {
		t.Fatalf("expected validator to succeed, got %s", validatorErr)
	}

	_, err := NewLoadBalancerController(fs, config, testInformers{services: mf}, validator)
	if err != nil {
		t.Fatalf("expected %v, got %s", nil, err)
	}

	// Family-disabled validation is now handled by the validator at startup.
	// Test that the validator correctly rejects IPv4 CIDRs when IPv4 is disabled.
	_, validatorErr = svcip.NewValidator(svcip.Config{
		LoadBalancerCIDRs: config.LoadBalancerCIDRs,
		ClusterIPCIDRs:    []string{"fd00::/112"},
		EnableIPv4:        false,
		EnableIPv6:        true,
	})
	if validatorErr == nil {
		t.Fatal("expected validator to fail with IPv4 disabled, but it succeeded")
	}

	// Test that the validator correctly rejects IPv6 CIDRs when IPv6 is disabled.
	_, validatorErr = svcip.NewValidator(svcip.Config{
		LoadBalancerCIDRs: config.LoadBalancerCIDRs,
		ClusterIPCIDRs:    []string{"10.96.0.0/12"},
		EnableIPv4:        true,
		EnableIPv6:        false,
	})
	if validatorErr == nil {
		t.Fatal("expected validator to fail with IPv6 disabled, but it succeeded")
	}
}

// TestAllocateServiceBurstGetsDistinctIPs covers services allocated back to back before the service lister has seen
// the status updates of the earlier ones, as happens when the leader walks all services. Each must get its own
// address.
func TestAllocateServiceBurstGetsDistinctIPs(t *testing.T) {
	const burst = 3
	clientset := fake.NewSimpleClientset()
	svcs := make([]v1core.Service, burst)
	for i := range svcs {
		svcs[i] = makeTestService()
		svcs[i].Name = testName + string(rune('a'+i))
		svcs[i].Spec.IPFamilies = []v1core.IPFamily{v1core.IPv4Protocol}
		if _, err := clientset.CoreV1().Services(svcs[i].Namespace).Create(context.Background(), &svcs[i],
			metav1.CreateOptions{}); err != nil {
			t.Fatalf("failed to create service: %v", err)
		}
	}

	ir4, ir6 := makeIPRanges("10.0.0.0/29")
	lbc := &LoadBalancerController{
		clientset:  clientset,
		unitTestWG: &sync.WaitGroup{},
		ipv4Ranges: ir4,
		ipv6Ranges: ir6,
		// The lister never sees the status updates, like an informer that has not caught up yet.
		svcLister: newMockIndexer(),
	}

	for i := range svcs {
		if err := lbc.allocateService(&svcs[i]); err != nil {
			t.Fatalf("failed to allocate service %s: %v", svcs[i].Name, err)
		}
	}
	lbc.unitTestWG.Wait()

	seen := make(map[string]string, burst)
	for _, svc := range svcs {
		got, err := clientset.CoreV1().Services(svc.Namespace).Get(context.Background(), svc.Name,
			metav1.GetOptions{})
		if err != nil {
			t.Fatalf("failed to get service: %v", err)
		}
		if len(got.Status.LoadBalancer.Ingress) != 1 {
			t.Fatalf("expected 1 ingress IP for %s, got %v", svc.Name, got.Status.LoadBalancer.Ingress)
		}
		ip := got.Status.LoadBalancer.Ingress[0].IP
		if other, dup := seen[ip]; dup {
			t.Fatalf("services %s and %s were both given %s", other, svc.Name, ip)
		}
		seen[ip] = svc.Name
	}
}

func TestPendingIPs(t *testing.T) {
	lbc := &LoadBalancerController{}
	a, b, c := net.ParseIP("10.0.0.1"), net.ParseIP("10.0.0.2"), net.ParseIP("fd00::3")

	if got := lbc.pendingIPs(); got != nil {
		t.Fatalf("expected no pending IPs, got %v", got)
	}

	lbc.reserveIPs(a, b, c, nil)
	lbc.pending[c.String()] = time.Now().Add(-2 * pendingAllocationTTL)

	// a now shows up in the lister, c has expired, so only b is still pending.
	got := lbc.pendingIPs([]net.IP{a})
	if len(got) != 1 || !got[0].Equal(b) {
		t.Fatalf("expected only %s pending, got %v", b, got)
	}
	if len(lbc.pending) != 1 {
		t.Fatalf("expected the shown and expired reservations to be dropped, got %v", lbc.pending)
	}

	lbc.releaseIPs(b, nil)
	if got := lbc.pendingIPs(); got != nil {
		t.Fatalf("expected no pending IPs after release, got %v", got)
	}
}

func TestUpdateServiceFailureReleasesIPs(t *testing.T) {
	lbc := &LoadBalancerController{clientset: fake.NewSimpleClientset()}
	ip := net.ParseIP("10.0.0.1")
	lbc.reserveIPs(ip)

	svc := makeTestService() // not created in the clientset, so the update fails
	lbc.updateService(&svc, ip)

	if got := lbc.pendingIPs(); got != nil {
		t.Fatalf("expected the reservation to be released after a failed update, got %v", got)
	}
}

// TestAllocateServiceQueuedTwiceKeepsOneAddress covers a service queued again (by OnUpdate and walkServices, for
// example) before the informer sees its first status update. Both allocations see no ingress IP, but the service must
// end up with a single address, and the address it doesn't use must go back to the pool.
func TestAllocateServiceQueuedTwiceKeepsOneAddress(t *testing.T) {
	clientset := fake.NewSimpleClientset()
	svc := makeTestService()
	svc.Spec.IPFamilies = []v1core.IPFamily{v1core.IPv4Protocol}
	if _, err := clientset.CoreV1().Services(svc.Namespace).Create(context.Background(), &svc,
		metav1.CreateOptions{}); err != nil {
		t.Fatalf("failed to create service: %v", err)
	}

	ir4, ir6 := makeIPRanges("10.0.0.0/29")
	lbc := &LoadBalancerController{
		clientset:  clientset,
		unitTestWG: &sync.WaitGroup{},
		ipv4Ranges: ir4,
		ipv6Ranges: ir6,
		svcLister:  newMockIndexer(), // never sees the status update
	}

	for range 2 {
		queued := svc
		if err := lbc.allocateService(&queued); err != nil {
			t.Fatalf("failed to allocate service: %v", err)
		}
		lbc.unitTestWG.Wait()
	}

	got, err := clientset.CoreV1().Services(svc.Namespace).Get(context.Background(), svc.Name, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("failed to get service: %v", err)
	}
	if len(got.Status.LoadBalancer.Ingress) != 1 {
		t.Fatalf("expected one ingress IP, got %v", got.Status.LoadBalancer.Ingress)
	}
	pending := lbc.pendingIPs()
	if len(pending) != 1 || pending[0].String() != got.Status.LoadBalancer.Ingress[0].IP {
		t.Fatalf("expected only the assigned address %s to stay reserved, got %v",
			got.Status.LoadBalancer.Ingress[0].IP, pending)
	}
}

func TestAllocateServiceUpgradeToRequireDualStack(t *testing.T) {
	const ip4, ip6 = "10.0.0.1", "fd00::1"
	tests := []struct {
		name        string
		existing    string
		takenIP     string // held by another service
		wantIngress []string
		wantErr     string
	}{
		{
			name:        "IPv4 to dual",
			existing:    ip4,
			wantIngress: []string{ip4, ip6},
		},
		{
			name:        "IPv6 to dual",
			existing:    ip6,
			wantIngress: []string{ip6, ip4},
		},
		{
			name:        "missing family's range is full",
			existing:    ip4,
			takenIP:     ip6,
			wantIngress: []string{ip4},
			wantErr:     "IPv6: no IPs left to allocate",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			svc := makeTestService()
			policy := v1core.IPFamilyPolicyRequireDualStack
			svc.Spec.IPFamilyPolicy = &policy
			appendIngressIP(&svc, net.ParseIP(tt.existing))
			clientset := fake.NewSimpleClientset(&svc)

			lister := newMockIndexer(&svc)
			if tt.takenIP != "" {
				other := makeTestService()
				other.Name = "other"
				appendIngressIP(&other, net.ParseIP(tt.takenIP))
				lister = newMockIndexer(&svc, &other)
			}

			// Each range holds a single address so that we know exactly which one gets added
			ir4, ir6 := makeIPRanges(ip4+"/32", ip6+"/128")
			lbc := &LoadBalancerController{
				clientset:  clientset,
				unitTestWG: &sync.WaitGroup{},
				ipv4Ranges: ir4,
				ipv6Ranges: ir6,
				svcLister:  lister,
			}

			err := lbc.allocateService(&svc)
			lbc.unitTestWG.Wait()
			if tt.wantErr == "" {
				assert.NoError(t, err)
			} else {
				assert.ErrorContains(t, err, tt.wantErr)
				assert.Empty(t, lbc.pendingIPs(), "a failed allocation should leave no reservations")
			}

			got, err := clientset.CoreV1().Services(svc.Namespace).Get(context.Background(), svc.Name,
				metav1.GetOptions{})
			if err != nil {
				t.Fatalf("failed to get service: %v", err)
			}
			var ingress []string
			for _, lbi := range got.Status.LoadBalancer.Ingress {
				ingress = append(ingress, lbi.IP)
			}
			assert.Equal(t, tt.wantIngress, ingress)
		})
	}
}

func TestUpdateServiceReservationAfterFailedWrite(t *testing.T) {
	tests := []struct {
		name        string
		err         error
		wantPending bool
	}{
		{
			name:        "write rejected by the API server is released",
			err:         apierrors.NewForbidden(v1core.Resource("services"), testName, errors.New("denied")),
			wantPending: false,
		},
		{
			name:        "dropped connection keeps the reservation",
			err:         errors.New("connection reset by peer"),
			wantPending: true,
		},
		{
			name:        "server timeout keeps the reservation",
			err:         apierrors.NewTimeoutError("request timed out", 1),
			wantPending: true,
		},
		{
			name:        "server error keeps the reservation",
			err:         apierrors.NewInternalError(errors.New("etcdserver: request timed out")),
			wantPending: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clientset := fake.NewSimpleClientset()
			svc := makeTestService()
			if _, err := clientset.CoreV1().Services(svc.Namespace).Create(context.Background(), &svc,
				metav1.CreateOptions{}); err != nil {
				t.Fatalf("failed to create service: %v", err)
			}
			clientset.PrependReactor("update", "services",
				func(action k8stesting.Action) (bool, runtime.Object, error) {
					return action.GetSubresource() == "status", nil, tt.err
				})

			lbc := &LoadBalancerController{clientset: clientset}
			ip := net.ParseIP("10.0.0.1")
			lbc.reserveIPs(ip)
			lbc.updateService(&svc, ip)

			if got := len(lbc.pendingIPs()) == 1; got != tt.wantPending {
				t.Fatalf("expected reservation kept=%t, got %t", tt.wantPending, got)
			}
		})
	}
}

func expectLeaderState(t *testing.T, isLeaderChan <-chan bool, want bool) {
	t.Helper()
	select {
	case got := <-isLeaderChan:
		if got != want {
			t.Fatalf("expected leader state %t, got %t", want, got)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for leader state %t", want)
	}
}

func TestRunLeaderElectionRejoinsAfterLosingLease(t *testing.T) {
	var apiDown atomic.Bool
	clientset := fake.NewSimpleClientset()
	clientset.PrependReactor("*", "leases", func(_ k8stesting.Action) (bool, runtime.Object, error) {
		if apiDown.Load() {
			return true, nil, errors.New("api server unreachable")
		}
		return false, nil, nil
	})

	lbc := &LoadBalancerController{
		lock: &resourcelock.LeaseLock{
			LeaseMeta:  metav1.ObjectMeta{Name: "kube-router-lballoc", Namespace: "kube-system"},
			Client:     clientset.CoordinationV1(),
			LockConfig: resourcelock.ResourceLockConfig{Identity: testName},
		},
		leaseDuration: time.Second,
		renewDeadline: 500 * time.Millisecond,
		retryPeriod:   100 * time.Millisecond,
	}

	ctx, cancel := context.WithCancel(context.Background())
	isLeaderChan := make(chan bool)
	done := make(chan struct{})
	go func() {
		lbc.runLeaderElection(ctx, isLeaderChan)
		close(done)
	}()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("runLeaderElection did not return after cancel")
		}
	}()

	expectLeaderState(t, isLeaderChan, true)

	apiDown.Store(true)
	expectLeaderState(t, isLeaderChan, false)

	apiDown.Store(false)
	expectLeaderState(t, isLeaderChan, true)
}
