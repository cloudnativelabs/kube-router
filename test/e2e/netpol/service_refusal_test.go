package netpol_e2e

// Tests that a Service with no endpoints still refuses connections, needing no NetworkPolicy; opt-in.

import (
	"context"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

const (
	// refusalProbeTimeout is how long one connection attempt may take before agnhost reports TIMEOUT
	refusalProbeTimeout = time.Second
	// refusalSettleTimeout is how long kube-proxy gets to program a Service, while a connect can time out regardless.
	refusalSettleTimeout = 30 * time.Second
	outcomeConnected     = "CONNECTED"
	outcomeRefused       = "REFUSED"
	// refusalDumpMaxLines bounds each command's output in the failure dump
	refusalDumpMaxLines = 500
)

// serviceRefusalEnabled reports whether E2E_SERVICE_REFUSAL opts in to this spec
func serviceRefusalEnabled() bool {
	v := strings.ToLower(os.Getenv("E2E_SERVICE_REFUSAL"))
	return v != "" && v != "0" && v != "false"
}

// serviceRefusalIPv6Enabled reports whether E2E_SERVICE_REFUSAL_IPV6 makes the spec assert IPv6 refusal too
func serviceRefusalIPv6Enabled() bool {
	v := strings.ToLower(os.Getenv("E2E_SERVICE_REFUSAL_IPV6"))
	return v != "" && v != "0" && v != "false"
}

// connectOutcome returns CONNECTED or agnhost's first failure word (REFUSED, TIMEOUT, OTHER, DNS, UNKNOWN).
func connectOutcome(clientPod *corev1.Pod, hostPort string) string {
	GinkgoHelper()
	cmd := []string{"/agnhost", "connect", "--timeout=" + refusalProbeTimeout.String(), hostPort}
	stdout, stderr, exitCode, err := execInPod(clientPod.Namespace, clientPod.Name,
		clientPod.Spec.Containers[0].Name, cmd)
	outcome := outcomeConnected
	switch {
	case err != nil:
		outcome = "EXEC-ERROR"
	case exitCode != 0:
		outcome = "UNKNOWN"
		if words := strings.FieldsFunc(stderr, func(r rune) bool { return r == ':' || unicode.IsSpace(r) }); len(words) > 0 {
			outcome = words[0]
		}
	}
	GinkgoWriter.Printf("[probe] %s/%s → %s  outcome=%s (exit=%d err=%v stdout=%q stderr=%q)\n",
		clientPod.Namespace, clientPod.Name, hostPort, outcome, exitCode, err,
		strings.TrimSpace(stdout), strings.TrimSpace(stderr))
	return outcome
}

// createService creates a dual-stack TCP Service selecting app=selector, with cleanup, and returns it with ClusterIPs.
func createService(ns, name, selector string) *corev1.Service {
	GinkgoHelper()
	preferDualStack := corev1.IPFamilyPolicyPreferDualStack
	svc, err := k8sClient.CoreV1().Services(ns).Create(context.Background(), &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
		Spec: corev1.ServiceSpec{
			Selector:       map[string]string{"app": selector},
			IPFamilyPolicy: &preferDualStack,
			Ports: []corev1.ServicePort{{
				Name:       "tcp",
				Protocol:   corev1.ProtocolTCP,
				Port:       serverPort,
				TargetPort: intstr.FromInt(serverPort),
			}},
		},
	}, metav1.CreateOptions{})
	Expect(err).NotTo(HaveOccurred(), "create Service %s/%s", ns, name)
	DeferCleanup(func() {
		_ = k8sClient.CoreV1().Services(ns).Delete(context.Background(), name, metav1.DeleteOptions{})
	})
	return svc
}

// clusterIPFamily names an address's family for failure messages
func clusterIPFamily(ip string) string {
	if strings.Contains(ip, ":") {
		return "IPv6"
	}
	return "IPv4"
}

// refusalNodeDumps run in the kube-router pod (the node's netns) to show where a refusal's ICMP reply died.
var refusalNodeDumps = [][]string{
	{"sh", "-c", "nstat -az 2>/dev/null || cat /proc/net/snmp /proc/net/snmp6"},
	{"sysctl", "net.ipv6.icmp.ratelimit", "net.ipv4.icmp_ratelimit"},
	{"ip", "-6", "route"},
}

// dumpRefusalState writes ICMP counters, rate limits and IPv6 routes to GinkgoWriter; run it before the pods go.
func dumpRefusalState(client *corev1.Pod) {
	dump := func(ns, pod, container string, cmd []string) {
		GinkgoWriter.Printf("[debug] --- %s in %s/%s ---\n", strings.Join(cmd, " "), ns, pod)
		stdout, stderr, exitCode, err := execInPod(ns, pod, container, cmd)
		if err != nil || exitCode != 0 {
			GinkgoWriter.Printf("[debug] failed: exit=%d err=%v stderr=%s\n", exitCode, err, strings.TrimSpace(stderr))
		}
		lines := strings.Split(strings.TrimRight(stdout, "\n"), "\n")
		if len(lines) > refusalDumpMaxLines {
			lines = append(lines[:refusalDumpMaxLines], "[debug] output truncated")
		}
		GinkgoWriter.Println(strings.Join(lines, "\n"))
	}
	GinkgoWriter.Println("[debug] === refusal state, taken before the spec's pods are deleted ===")
	if krPod := kubeRouterPodOnNode(client.Spec.NodeName); krPod == "" {
		GinkgoWriter.Printf("[debug] no kube-router pod on node %s\n", client.Spec.NodeName)
	} else {
		for _, cmd := range refusalNodeDumps {
			dump(kubeSystemNS, krPod, "kube-router", cmd)
		}
	}
	dump(client.Namespace, client.Name, client.Spec.Containers[0].Name, []string{"cat", "/proc/net/snmp6"})
}

var _ = Describe("Service refusal", func() {
	var client *corev1.Pod

	BeforeEach(func() {
		if !serviceRefusalEnabled() {
			Skip("set E2E_SERVICE_REFUSAL=1 to run the no-endpoint Service refusal spec")
		}
	})

	// JustAfterEach runs before DeferCleanup deletes the pods, which the ReportAfterEach dump cannot
	JustAfterEach(func() {
		if CurrentSpecReport().Failed() && client != nil {
			dumpRefusalState(client)
		}
	})

	It("refuses a connection to a Service with no endpoints and connects to one with a backend", func() {
		ns := createNamespace(nil)
		client = launchClient(ns.Name, "client", map[string]string{"app": "client"})
		launchServer(ns.Name, "backend", map[string]string{"app": "backend"})
		empty := createService(ns.Name, "no-endpoints", "nothing-has-this-label")
		control := createService(ns.Name, "control", "backend")

		hostPort := func(ip string) string { return net.JoinHostPort(ip, strconv.Itoa(serverPort)) }
		Expect(empty.Spec.ClusterIPs).NotTo(BeEmpty(), "no-endpoints Service got no ClusterIP")

		for _, ip := range control.Spec.ClusterIPs {
			Eventually(func() string {
				return connectOutcome(client, hostPort(ip))
			}, refusalSettleTimeout, probeInterval).Should(Equal(outcomeConnected),
				"%s ClusterIP %s of the control Service with a backend: connection should succeed", clusterIPFamily(ip), ip)
		}

		// Every attempt probes every family, so the failure message and the report show both outcomes
		assertIPv6 := serviceRefusalIPv6Enabled()
		outcomes := map[string]string{}
		allRefused := func() bool {
			refused := true
			for _, ip := range empty.Spec.ClusterIPs {
				family := clusterIPFamily(ip)
				outcomes[family] = connectOutcome(client, hostPort(ip))
				if outcomes[family] != outcomeRefused && (family == "IPv4" || assertIPv6) {
					refused = false
				}
			}
			return refused
		}
		Eventually(allRefused, refusalSettleTimeout, probeInterval).Should(BeTrue(), func() string {
			return fmt.Sprintf("Service %v with no endpoints: want REFUSED within %s (IPv6 asserted: %t), last outcomes %v; "+
				"TIMEOUT means a firewall accepts the packet ahead of kube-proxy's REJECT",
				empty.Spec.ClusterIPs, refusalProbeTimeout, assertIPv6, outcomes)
		})
		AddReportEntry("no-endpoints Service outcomes", fmt.Sprintf("%v (IPv6 asserted: %t)", outcomes, assertIPv6))
	})
})
