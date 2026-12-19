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
	// refusalProbeTimeout outlasts the first SYN retransmit, after one second. Over IPv6 a REJECT on the client's own
	// node answers while connect() still holds the socket, so the kernel drops that answer (TcpExtLockDroppedIcmps) and
	// only the one to the retransmit refuses the connection.
	refusalProbeTimeout = 3 * time.Second
	// refusalSettleTimeout is how long kube-proxy gets to program a Service, while a connect can time out regardless.
	refusalSettleTimeout = 30 * time.Second
	outcomeConnected     = "CONNECTED"
	outcomeRefused       = "REFUSED"
)

// serviceRefusalEnabled reports whether E2E_SERVICE_REFUSAL opts in to this spec
func serviceRefusalEnabled() bool {
	v := strings.ToLower(os.Getenv("E2E_SERVICE_REFUSAL"))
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

var _ = Describe("Service refusal", func() {
	BeforeEach(func() {
		if !serviceRefusalEnabled() {
			Skip("set E2E_SERVICE_REFUSAL=1 to run the no-endpoint Service refusal spec")
		}
	})

	It("refuses a connection to a Service with no endpoints and connects to one with a backend", func() {
		ns := createNamespace(nil)
		client := launchClient(ns.Name, "client", map[string]string{"app": "client"})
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
		outcomes := map[string]string{}
		allRefused := func() bool {
			refused := true
			for _, ip := range empty.Spec.ClusterIPs {
				family := clusterIPFamily(ip)
				outcomes[family] = connectOutcome(client, hostPort(ip))
				if outcomes[family] != outcomeRefused {
					refused = false
				}
			}
			return refused
		}
		Eventually(allRefused, refusalSettleTimeout, probeInterval).Should(BeTrue(), func() string {
			return fmt.Sprintf("Service %v with no endpoints: want REFUSED within %s, last outcomes %v; "+
				"TIMEOUT, or OTHER with no route to host, means a firewall accepts the packet ahead of kube-proxy's REJECT",
				empty.Spec.ClusterIPs, refusalProbeTimeout, outcomes)
		})
	})
})
