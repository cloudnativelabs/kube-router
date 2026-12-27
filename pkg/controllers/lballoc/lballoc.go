package lballoc

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/cloudnativelabs/kube-router/v2/pkg/healthcheck"
	"github.com/cloudnativelabs/kube-router/v2/pkg/options"
	"github.com/cloudnativelabs/kube-router/v2/pkg/svcip"
	"github.com/cloudnativelabs/kube-router/v2/pkg/utils"
	v1core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/tools/leaderelection"
	"k8s.io/client-go/tools/leaderelection/resourcelock"
	"k8s.io/client-go/util/retry"
	"k8s.io/klog/v2"
)

const loadBalancerClassName = "kube-router"

type ipRanges struct {
	ipRanges   []net.IPNet
	rangeIndex int
	currentIP  net.IP
}

// Informers is the set of shared informers the LBC reads from. We declare it here rather than accepting a
// full informer factory so that the controller can only reach the resources it actually watches.
type Informers interface {
	Services() cache.SharedIndexInformer
}

type LoadBalancerController struct {
	ipv4Ranges   *ipRanges
	ipv6Ranges   *ipRanges
	svcLister    cache.Indexer
	lock         *resourcelock.LeaseLock
	addChan      chan v1core.Service
	allocateChan chan v1core.Service
	clientset    kubernetes.Interface
	isDefault    bool
	syncPeriod   time.Duration
	unitTestWG   *sync.WaitGroup

	// pending holds addresses that were handed out but that the service lister may not show yet: the status update
	// runs asynchronously and the informer only sees it afterwards. Without it, the next service in a burst would be
	// given the same address. Entries are dropped once the lister shows the address, when the update fails, or after
	// pendingAllocationTTL.
	pendingMu sync.Mutex
	pending   map[string]time.Time

	leaseDuration time.Duration
	renewDeadline time.Duration
	retryPeriod   time.Duration
}

// pendingAllocationTTL bounds how long an address stays reserved without showing up in the service lister, so that a
// reservation can not leak if the service is deleted before the informer sees its status update.
const pendingAllocationTTL = 2 * time.Minute

func getNamespace() (namespace string, err error) {
	ns := os.Getenv("POD_NAMESPACE")
	if ns != "" {
		return ns, nil
	}

	nb, err := os.ReadFile("/var/run/secrets/kubernetes.io/serviceaccount/namespace")
	if err == nil {
		return string(nb), nil
	}

	return "", errors.New("unable to get namespace from kubernetes environment or $POD_NAMESPACE")
}

func getPodname() (podname string, err error) {
	podname = os.Getenv("POD_NAME")
	if podname != "" {
		return podname, nil
	}
	return "", errors.New("unable to get pod name from $POD_NAME")
}

func copyIP(ip net.IP) net.IP {
	return append(net.IP{}, ip...)
}

func newipRanges(ranges []net.IPNet) *ipRanges {
	var cip net.IP
	if len(ranges) == 0 {
		cip = nil
	} else {
		cip = copyIP(ranges[0].IP)
	}
	ir := &ipRanges{
		ipRanges:  ranges,
		currentIP: cip,
	}

	return ir
}

func (ir *ipRanges) inc() {
	cn := ir.ipRanges[ir.rangeIndex]
	ci := copyIP(ir.currentIP)

	// Increment the current IP address
	// 10.0.0.3 will increment to 10.0.0.4
	// 10.0.0.255 will increment to 10.0.1.0
	for i := range slices.Backward(ci) {
		ci[i]++
		if ci[i] > 0 { // if the byte didn't overflow to zero, don't increment the byte to the left
			break
		}
	}

	// If the new address is not in the current IP range, move to the first IP in the next range
	// If the current range is the last, move to the first IP in the first range
	if !cn.Contains(ci) {
		if ir.rangeIndex == len(ir.ipRanges)-1 {
			ir.rangeIndex = 0
		} else {
			ir.rangeIndex++
		}
		ci = copyIP(ir.ipRanges[ir.rangeIndex].IP)
	}

	ir.currentIP = ci
}

func ipInAllocated(ip net.IP, allocated []net.IP) bool {
	for _, cip := range allocated {
		if cip.Equal(ip) {
			return true
		}
	}
	return false
}

func (ir *ipRanges) getNextFreeIP(allocated []net.IP) (net.IP, error) {
	startIP := copyIP(ir.currentIP)
	if len(startIP) == 0 {
		return nil, errors.New("no IPs left to allocate")
	}
	ip := startIP
	for {
		if !ipInAllocated(ip, allocated) {
			return ip, nil
		}
		ir.inc()
		ip = ir.currentIP
		if ip.Equal(startIP) {
			break
		}
	}
	return nil, errors.New("no IPs left to allocate")
}

func (ir *ipRanges) Len() int {
	return len(ir.ipRanges)
}

func (ir *ipRanges) Contains(ip net.IP) bool {
	return utils.IsIPInRanges(ip, ir.ipRanges)
}

// runLeaderElection calls RunOrDie in a loop, because RunOrDie returns when the lease is lost
func (lbc *LoadBalancerController) runLeaderElection(ctx context.Context, isLeaderChan chan<- bool) {
	for ctx.Err() == nil {
		leaderelection.RunOrDie(ctx, leaderelection.LeaderElectionConfig{
			Lock:            lbc.lock,
			ReleaseOnCancel: false,
			LeaseDuration:   lbc.leaseDuration,
			RenewDeadline:   lbc.renewDeadline,
			RetryPeriod:     lbc.retryPeriod,
			Callbacks: leaderelection.LeaderCallbacks{
				OnStartedLeading: func(c context.Context) {
					select {
					case isLeaderChan <- true:
					case <-c.Done():
					}
				},
				OnStoppedLeading: func() {
					select {
					case isLeaderChan <- false:
					case <-ctx.Done():
					}
				},
				OnNewLeader: func(_ string) {},
			},
		})
	}
}

func (lbc *LoadBalancerController) OnAdd(obj any, isInitialList bool) {
	if svc, ok := obj.(*v1core.Service); ok {
		lbc.addChan <- *svc
	}
}

func (lbc *LoadBalancerController) OnDelete(obj any) {
}

func (lbc *LoadBalancerController) OnUpdate(oldObj any, newObj any) {
	if svc, ok := newObj.(*v1core.Service); ok {
		lbc.addChan <- *svc
	}
}

func getIPFamilies(families []v1core.IPFamily) (v4, v6 bool) {
	for _, ipf := range families {
		//nolint:exhaustive // we don't need exhaustive searching for IP Families
		switch ipf {
		case v1core.IPv4Protocol:
			v4 = true
		case v1core.IPv6Protocol:
			v6 = true
		}
	}
	return v4, v6
}

func getCurrentIngressFamilies(svc *v1core.Service) (v4, v6 bool) {
	for _, lbi := range svc.Status.LoadBalancer.Ingress {
		ip := net.ParseIP(lbi.IP)
		switch {
		case ip == nil:
			continue
		case ip.To4() != nil:
			v4 = true
		case ip.To4() == nil:
			v6 = true
		}
	}
	return v4, v6
}

func checkIngress(svc *v1core.Service) bool {
	want4, want6 := getIPFamilies(svc.Spec.IPFamilies)
	have4, have6 := getCurrentIngressFamilies(svc)

	if want4 != have4 {
		return true
	}
	if want6 != have6 {
		return true
	}
	return false
}

func (lbc *LoadBalancerController) checkClass(svc *v1core.Service) bool {
	cls := ""
	if svc.Spec.LoadBalancerClass != nil {
		cls = *svc.Spec.LoadBalancerClass
	}

	switch {
	case cls == loadBalancerClassName:
		return true
	case lbc.isDefault && cls == "default":
		return true
	case lbc.isDefault && cls == "":
		return true
	}

	return false
}

func (lbc *LoadBalancerController) shouldAllocate(svc *v1core.Service) bool {
	if svc.Spec.Type != v1core.ServiceTypeLoadBalancer {
		return false
	}
	if !lbc.checkClass(svc) {
		return false
	}
	if !checkIngress(svc) {
		return false
	}

	return true
}

func (lbc *LoadBalancerController) walkServices() {
	var svc *v1core.Service
	var ok bool
	for _, obj := range lbc.svcLister.List() {
		if svc, ok = obj.(*v1core.Service); !ok {
			continue
		}
		if lbc.shouldAllocate(svc) {
			lbc.addChan <- *svc
		}
	}
}

func (lbc *LoadBalancerController) canAllocate(svc v1core.Service) error {
	canV4 := lbc.ipv4Ranges.Len() != 0
	canV6 := lbc.ipv6Ranges.Len() != 0
	requireDual := (svc.Spec.IPFamilyPolicy != nil && *svc.Spec.IPFamilyPolicy == v1core.IPFamilyPolicyRequireDualStack)
	// A family that already has an ingress IP doesn't need a range, because we won't allocate for it
	have4, have6 := getCurrentIngressFamilies(&svc)
	if requireDual && !have4 && !canV4 {
		return errors.New("IPv4 address required, but no IPv4 ranges available")
	}
	if requireDual && !have6 && !canV6 {
		return errors.New("IPv6 address required, but no IPv6 ranges available")
	}

	ipv4, ipv6 := getIPFamilies(svc.Spec.IPFamilies)
	if ipv4 && !canV4 && !ipv6 {
		return errors.New("no IPv4 ranges specified")
	}
	if ipv6 && !canV6 && !ipv4 {
		return errors.New("no IPv6 ranges specified")
	}

	return nil
}

func (lbc *LoadBalancerController) getIPsFromService(svc *v1core.Service) ([]net.IP, []net.IP) {
	v4 := make([]net.IP, 0)
	v6 := make([]net.IP, 0)

	allips := make([]string, 0)
	allips = append(allips, svc.Spec.ExternalIPs...)
	for _, lin := range svc.Status.LoadBalancer.Ingress {
		if lin.IP == "" {
			continue
		}
		allips = append(allips, lin.IP)
	}

	for _, sip := range allips {
		ip := net.ParseIP(sip)
		if ip == nil {
			continue
		}
		ip4 := ip.To4()
		switch {
		case ip4 != nil && lbc.ipv4Ranges.Contains(ip4):
			v4 = append(v4, ip4)
		case lbc.ipv6Ranges.Contains(ip):
			v6 = append(v6, ip)
		}
	}

	return v4, v6
}

func (lbc *LoadBalancerController) getAllocatedIPs() ([]net.IP, []net.IP) {
	allocated4 := make([]net.IP, 0)
	allocated6 := make([]net.IP, 0)
	var svc *v1core.Service
	var ok bool
	for _, obj := range lbc.svcLister.List() {
		if svc, ok = obj.(*v1core.Service); !ok {
			continue
		}
		ips4, ips6 := lbc.getIPsFromService(svc)
		allocated4 = append(allocated4, ips4...)
		allocated6 = append(allocated6, ips6...)
	}

	for _, ip := range lbc.pendingIPs(allocated4, allocated6) {
		if ip.To4() != nil {
			allocated4 = append(allocated4, ip)
		} else {
			allocated6 = append(allocated6, ip)
		}
	}
	return allocated4, allocated6
}

// pendingIPs returns the reserved addresses the lister does not show yet, and forgets reservations that the lister
// already shows or that have expired.
func (lbc *LoadBalancerController) pendingIPs(listed ...[]net.IP) []net.IP {
	lbc.pendingMu.Lock()
	defer lbc.pendingMu.Unlock()

	if len(lbc.pending) == 0 {
		return nil
	}
	for _, ips := range listed {
		for _, ip := range ips {
			delete(lbc.pending, ip.String())
		}
	}

	now := time.Now()
	ips := make([]net.IP, 0, len(lbc.pending))
	for ip, reserved := range lbc.pending {
		if now.Sub(reserved) > pendingAllocationTTL {
			delete(lbc.pending, ip)
			continue
		}
		ips = append(ips, net.ParseIP(ip))
	}
	return ips
}

// reserveIPs marks addresses as handed out until the service lister shows them.
func (lbc *LoadBalancerController) reserveIPs(ips ...net.IP) {
	lbc.pendingMu.Lock()
	defer lbc.pendingMu.Unlock()

	if lbc.pending == nil {
		lbc.pending = make(map[string]time.Time)
	}
	now := time.Now()
	for _, ip := range ips {
		if ip != nil {
			lbc.pending[ip.String()] = now
		}
	}
}

// releaseIPs drops reservations for addresses that were not assigned after all.
func (lbc *LoadBalancerController) releaseIPs(ips ...net.IP) {
	lbc.pendingMu.Lock()
	defer lbc.pendingMu.Unlock()

	for _, ip := range ips {
		if ip != nil {
			delete(lbc.pending, ip.String())
		}
	}
}

func appendIngressIP(svc *v1core.Service, ip net.IP) {
	lbi := v1core.LoadBalancerIngress{
		IP: ip.String(),
	}
	svc.Status.LoadBalancer.Ingress = append(svc.Status.LoadBalancer.Ingress, lbi)
}

func (lbc *LoadBalancerController) updateService(svc *v1core.Service, ips ...net.IP) {
	// This is only non-nil during certain unit tests that need to understand when this goroutine is finished to remove
	// chance of race conditions
	if lbc.unitTestWG != nil {
		defer lbc.unitTestWG.Done()
	}

	if lbc.clientset == nil {
		panic("clientset")
	}
	if lbc.clientset.CoreV1() == nil {
		panic("corev1")
	}
	svcClient := lbc.clientset.CoreV1().Services(svc.Namespace)
	var unused []net.IP
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		curSvc, err := svcClient.Get(context.TODO(), svc.Name, metav1.GetOptions{})
		if err != nil {
			return err
		}
		// The same service can be queued again before the informer sees an earlier status update for it, so only
		// assign an address for a family it doesn't have yet. Otherwise one service would hold several addresses.
		have4, have6 := getCurrentIngressFamilies(curSvc)
		unused = unused[:0]
		added := false
		for _, ip := range ips {
			if ip == nil {
				continue
			}
			if isV4 := ip.To4() != nil; (isV4 && have4) || (!isV4 && have6) {
				unused = append(unused, ip)
				continue
			}
			appendIngressIP(curSvc, ip)
			added = true
		}
		if !added {
			return nil
		}
		_, err = svcClient.UpdateStatus(context.TODO(), curSvc, metav1.UpdateOptions{})
		return err
	})
	if err != nil {
		// Keep the reservation when the update may have been saved anyway; it is dropped once the lister shows the
		// address, or when it expires.
		if statusWriteRejected(err) {
			lbc.releaseIPs(ips...)
		}
		klog.Errorf("unable to update %s in %s: %s", svc.Name, svc.Namespace, err)
		return
	}
	lbc.releaseIPs(unused...)
}

// statusWriteRejected tells whether a failed service status update is known not to have been saved: the API server
// answered with a client error. After a dropped connection, a timeout or a server error, the update may still have been
// saved.
func statusWriteRejected(err error) bool {
	var status apierrors.APIStatus
	if !errors.As(err, &status) {
		return false
	}
	code := status.Status().Code
	return code >= http.StatusBadRequest && code < http.StatusInternalServerError && code != http.StatusRequestTimeout
}

func (lbc *LoadBalancerController) allocateService(svc *v1core.Service) error {
	allocated4, allocated6 := lbc.getAllocatedIPs()

	requireDual := (svc.Spec.IPFamilyPolicy != nil && *svc.Spec.IPFamilyPolicy == v1core.IPFamilyPolicyRequireDualStack)
	want4, want6 := getIPFamilies(svc.Spec.IPFamilies)
	have4, have6 := getCurrentIngressFamilies(svc)

	var ipv4, ipv6 net.IP
	var err4, err6 error
	if want4 && !have4 {
		ipv4, err4 = lbc.ipv4Ranges.getNextFreeIP(allocated4)
	}
	if want6 && !have6 {
		ipv6, err6 = lbc.ipv6Ranges.getNextFreeIP(allocated6)
	}

	// If no allocation was needed, the service already has all requested IPs
	if ipv4 == nil && ipv6 == nil && err4 == nil && err6 == nil {
		return nil
	}

	var errs []error
	if err4 != nil {
		errs = append(errs, fmt.Errorf("IPv4: %w", err4))
	}
	if err6 != nil {
		errs = append(errs, fmt.Errorf("IPv6: %w", err6))
	}

	if ipv4 == nil && ipv6 == nil {
		return fmt.Errorf("unable to allocate address: %w", errors.Join(errs...))
	}
	// A nil IP isn't enough to fail here, because we don't allocate for a family that already has an ingress IP
	if requireDual && len(errs) > 0 {
		return fmt.Errorf("unable to allocate dual-stack addresses: %w", errors.Join(errs...))
	}

	// This is only non-nil during certain unit tests that need to understand when this goroutine is finished to remove
	// chance of race conditions
	if lbc.unitTestWG != nil {
		lbc.unitTestWG.Add(1)
	}
	lbc.reserveIPs(ipv4, ipv6)
	go lbc.updateService(svc, ipv4, ipv6)
	return nil
}

func (lbc *LoadBalancerController) allocator() {
	for svc := range lbc.allocateChan {
		err := lbc.canAllocate(svc)
		if err != nil {
			klog.Errorf("can not allocate address for %s in %s: %s",
				svc.Name, svc.Namespace, err)
			continue
		}
		err = lbc.allocateService(&svc)
		if err != nil {
			klog.Errorf("failed to allocate address for %s in %s: %s",
				svc.Name, svc.Namespace, err)
			continue
		}
	}
}

func (lbc *LoadBalancerController) Run(healthChan chan<- *healthcheck.ControllerHeartbeat,
	stopCh <-chan struct{}, wg *sync.WaitGroup) {
	isLeader := false
	isLeaderChan := make(chan bool)
	ctx, cancel := context.WithCancel(context.Background())
	timer := time.NewTimer(lbc.syncPeriod)
	defer wg.Done()
	defer cancel()
	defer close(lbc.allocateChan)

	go lbc.runLeaderElection(ctx, isLeaderChan)
	go lbc.allocator()

	for {
		select {
		case <-stopCh:
			klog.Info("shutting down load balancer allocator controller")
			return
		case isLeader = <-isLeaderChan:
			if isLeader {
				klog.Info("became the load balancer controller leader, syncing...")
				// Fire the timer instead of spawning our own walk so that the leader sync goes through
				// the same heartbeat path below and can't overlap with a ticker-driven walk
				timer.Reset(0)
			}
		case svc := <-lbc.addChan:
			if isLeader && lbc.shouldAllocate(&svc) {
				lbc.allocateChan <- svc
			}
		case <-timer.C:
			timer.Reset(lbc.syncPeriod)
			// walkServices feeds addChan, which only this select drains, so the walk can't run
			// inline without deadlocking. It has no failure mode to record, hence no RecordSyncResult
			leader := isLeader
			go func() {
				_ = healthcheck.RunSync(healthChan, healthcheck.LoadBalancerController, func() error {
					if leader {
						lbc.walkServices()
					}
					return nil
				})
			}()
		}
	}
}

func NewLoadBalancerController(clientset kubernetes.Interface,
	config *options.KubeRouterConfig, informers Informers,
	ipRanges svcip.RangeQuerier,
) (*LoadBalancerController, error) {
	lbc := &LoadBalancerController{
		ipv4Ranges:   newipRanges(ipRanges.LoadBalancerIPRanges(v1core.IPv4Protocol)),
		ipv6Ranges:   newipRanges(ipRanges.LoadBalancerIPRanges(v1core.IPv6Protocol)),
		addChan:      make(chan v1core.Service),
		allocateChan: make(chan v1core.Service),
		clientset:    clientset,
		isDefault:    config.LoadBalancerDefaultClass,
		syncPeriod:   config.LoadBalancerSyncPeriod,

		leaseDuration: 15 * time.Second, //nolint:mnd // No reason for a 15 second constant
		renewDeadline: 10 * time.Second,
		retryPeriod:   2 * time.Second,
	}

	svcInformer := informers.Services()
	lbc.svcLister = svcInformer.GetIndexer()

	// The controller is its own ResourceEventHandler, see OnAdd/OnUpdate/OnDelete below. We register here so
	// that the wiring lives next to the handler methods themselves.
	if _, err := svcInformer.AddEventHandler(lbc); err != nil {
		return nil, fmt.Errorf("failed to add ServiceEventHandler: %w", err)
	}

	namespace, err := getNamespace()
	if err != nil {
		return nil, err
	}

	podname, err := getPodname()
	if err != nil {
		return nil, err
	}

	lbc.lock = &resourcelock.LeaseLock{
		LeaseMeta: metav1.ObjectMeta{
			Name:      "kube-router-lballoc",
			Namespace: namespace,
		},
		Client: clientset.CoordinationV1(),
		LockConfig: resourcelock.ResourceLockConfig{
			Identity: podname,
		},
	}

	return lbc, nil
}
