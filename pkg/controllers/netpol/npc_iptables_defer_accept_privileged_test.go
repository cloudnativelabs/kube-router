//go:build linux && privileged

package netpol

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/coreos/go-iptables/iptables"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"

	v1 "k8s.io/api/core/v1"
	"k8s.io/client-go/tools/cache"

	"github.com/cloudnativelabs/kube-router/v2/pkg/svcip"
	"github.com/cloudnativelabs/kube-router/v2/pkg/utils"
)

const (
	tDeferOurs      = "OURS"
	tDeferInline    = "INLINE-ACCEPT"
	tDeferLookalike = "LOOKALIKE"

	tInlineAcceptComment = "rule to explicitly ACCEPT traffic that comply to network policies"
	tHostTerminal        = `-m comment --comment "host terminal" -j DROP`
	// tHostDecoy mentions a KUBE-* jump in its comment only; it must not move the ACCEPT
	tHostDecoy = `-m comment --comment "pods via -j KUBE-DECOY" -j ACCEPT`
)

// Pod and Service CIDRs of a default cluster per family; tIPv6 only knows the CIDRs of the other tests.
var (
	tDeferPodCIDRs = map[v1.IPFamily]string{v1.IPv4Protocol: "10.244.0.0/16", v1.IPv6Protocol: "fd00:244::/112"}
	tDeferSvcCIDRs = map[v1.IPFamily]string{v1.IPv4Protocol: "10.96.0.0/16", v1.IPv6Protocol: "fd00:96::/112"}
)

// tBuiltinChain is a built-in chain as the host leaves it, and as it looks after a sync with the flag.
type tBuiltinChain struct {
	name   string
	seed   []string
	placed []string
}

var tBuiltinChains = []tBuiltinChain{
	{
		name: "INPUT",
		seed: []string{"-j KUBE-PROXY-FIREWALL", "-j KUBE-NODEPORTS", "-j KUBE-EXTERNAL-SERVICES", "-j KUBE-FIREWALL",
			tHostTerminal},
		placed: []string{"KUBE-ROUTER-INPUT", "KUBE-PROXY-FIREWALL", "KUBE-NODEPORTS", "KUBE-EXTERNAL-SERVICES",
			"KUBE-FIREWALL", tDeferOurs, "DROP"},
	},
	{
		name: "FORWARD",
		seed: []string{"-j KUBE-PROXY-FIREWALL", "-j KUBE-FORWARD", "-j KUBE-SERVICES", tHostTerminal, tHostDecoy},
		placed: []string{"KUBE-ROUTER-FORWARD", "KUBE-PROXY-FIREWALL", "KUBE-FORWARD", "KUBE-SERVICES", tDeferOurs,
			"DROP", "ACCEPT"},
	},
	{
		name: "OUTPUT",
		seed: []string{"-j KUBE-PROXY-FIREWALL", "-j KUBE-SERVICES", "-j KUBE-FIREWALL", tHostTerminal},
		placed: []string{"KUBE-ROUTER-OUTPUT", "KUBE-PROXY-FIREWALL", "KUBE-SERVICES", "KUBE-FIREWALL", tDeferOurs,
			"DROP"},
	},
}

var tForeignKubeChains = []string{"KUBE-PROXY-FIREWALL", "KUBE-NODEPORTS", "KUBE-EXTERNAL-SERVICES", "KUBE-FIREWALL",
	"KUBE-FORWARD", "KUBE-SERVICES"}

// tDeferFlows runs each flow in its own namespace per backend and family; a flow's steps build on each other.
var tDeferFlows = []struct {
	name string
	run  func(f *tDeferFixture)
}{
	{"enabled", tFlowEnabled},
	{"toggle", tFlowToggle},
	{"counterexample", tFlowCounterexample},
	{"default-deny", tFlowDefaultDeny},
	{"host-default-deny", tFlowHostDefaultDeny},
	{"race: prepend before the first insert", tFlowRaceFirstInsert},
	{"race: prepend while in place or moving", tFlowRacePlaced},
	{"race: foreign rule deleted", tFlowRaceForeignDelete},
	{"race: change on both attempts", tFlowRacePersistent},
	{"lookalikes", tFlowLookalikes},
	{"conflicting id", tFlowConflict},
}

// TestPrivilegedDeferAccept runs tDeferFlows against the kernel, for both backends and IP families.
func TestPrivilegedDeferAccept(t *testing.T) {
	for _, backend := range tBackends {
		for _, family := range tFamilies {
			for _, flow := range tDeferFlows {
				t.Run(backend+"/"+string(family)+"/"+flow.name, func(t *testing.T) {
					setUpIptablesTest(t)
					tUseBackend(t, backend, family)
					flow.run(&tDeferFixture{t: t, family: family, ipt: tNewIPTables(t, family)})
				})
			}
		}
	}
}

// tFlowEnabled covers the placement, a second run that writes nothing and the move after a new KUBE jump
func tFlowEnabled(f *tDeferFixture) {
	f.seed(nil)
	rec := &tWriteRecorder{}
	npc := f.start(rec, true, false)
	f.sync(npc)

	if f.step("placement") {
		f.assertPlaced()
	}

	if f.step("second run writes nothing") {
		before := f.snapshot()
		rec.builtin = nil
		f.sync(npc)
		assert.Empty(f.t, rec.builtin, "a second run with nothing changed wrote to the built-in chains")
		if !assert.Equal(f.t, before, f.snapshot(), "a second run changed the built-in chains") {
			f.dump()
		}
	}

	if f.step("moves after a new KUBE jump") {
		require.NoError(f.t, f.ipt.NewChain("filter", "KUBE-NEW"))
		want := map[string][]string{}
		for _, chain := range tBuiltinChains {
			ours := slices.Index(f.labels(chain.name), tDeferOurs)
			require.GreaterOrEqual(f.t, ours, 0, "no deferred ACCEPT in %s", chain.name)
			// right below ours
			require.NoError(f.t, f.ipt.Insert("filter", chain.name, ours+2, "-j", "KUBE-NEW"))
			want[chain.name] = slices.Insert(slices.Clone(chain.placed), ours, "KUBE-NEW")
		}

		f.sync(npc)

		for _, chain := range tBuiltinChains {
			f.assertLabels(chain.name, want[chain.name])
		}
	}
}

// tFlowToggle covers enabling, disabling and Cleanup(), restarting the controller as the flag is a process option.
func tFlowToggle(f *tDeferFixture) {
	f.seed(nil)

	if f.step("flag off keeps the inline ACCEPT") {
		f.sync(f.start(nil, false, false))
		f.assertBaseline()
	}

	if f.step("off to on") {
		rec := f.newGapRecorder()
		f.sync(f.start(rec, true, false))
		f.assertPlaced()
		f.assertNoGap(rec)
	}

	if f.step("on to off") {
		rec := f.newGapRecorder()
		npc := f.start(rec, false, false)
		f.sync(npc)
		f.assertBaseline()
		f.assertNoGap(rec)
		assert.Len(f.t, rec.builtin, len(tBuiltinChains), "expected one delete per built-in chain, got %v", rec.builtin)
		for _, chain := range tBuiltinChains {
			assert.Equal(f.t, 1, tCountPrefix(rec.builtin, "-D "+chain.name+" "), "deletes of %s: %v", chain.name,
				rec.builtin)
		}

		rec.builtin = nil
		f.sync(npc)
		assert.Empty(f.t, rec.builtin, "the removal should run once while the flag is off")
	}

	if f.step("Cleanup") {
		f.sync(f.start(nil, true, false))
		f.assertPlaced()

		// as in production, Cleanup runs on a bare controller, here with the flag off
		f.start(nil, false, false).Cleanup()

		for _, chain := range tBuiltinChains {
			f.assertLabels(chain.name, slices.DeleteFunc(tWithout(chain.placed, tDeferOurs),
				func(label string) bool { return strings.HasPrefix(label, "KUBE-ROUTER-") }))
		}
		for _, custom := range defaultChains {
			exists, err := f.ipt.ChainExists("filter", custom)
			require.NoError(f.t, err)
			assert.False(f.t, exists, "chain %s should have been deleted", custom)
		}
	}
}

// tFlowCounterexample starts from the layout that an ACCEPT right after kube-router's own jump would leave.
func tFlowCounterexample(f *tDeferFixture) {
	f.seed(map[string][]string{"FORWARD": {"-j KUBE-SERVICES", tHostTerminal}})
	npc := f.start(nil, true, false)
	require.NoError(f.t, npc.ensureRuleAtPosition(f.family, "FORWARD", 2, deferAcceptSpec()))
	f.assertLabels("FORWARD", []string{"KUBE-ROUTER-FORWARD", tDeferOurs, "KUBE-SERVICES", "DROP"})

	f.sync(npc)

	f.assertLabels("FORWARD", []string{"KUBE-ROUTER-FORWARD", "KUBE-SERVICES", tDeferOurs, "DROP"})
	for _, chain := range tBuiltinChains {
		if chain.name != "FORWARD" {
			f.assertLabels(chain.name, chain.placed)
		}
	}
}

// tFlowHostDefaultDeny sends UDP through both built-ins on the namespace's loopback interface.
// Simulate the policy verdict at each hook so the test doesn't depend on loopback retaining the mark.
func tFlowHostDefaultDeny(f *tDeferFixture) {
	t := f.t
	lo, err := netlink.LinkByName("lo")
	require.NoError(t, err)
	require.NoError(t, netlink.LinkSetUp(lo))
	network, ip := "udp4", net.IPv4(127, 0, 0, 1)
	if f.family == v1.IPv6Protocol {
		network, ip = "udp6", net.IPv6loopback
	}
	conn, err := net.ListenUDP(network, &net.UDPAddr{IP: ip})
	require.NoError(t, err)
	defer conn.Close()
	dst := conn.LocalAddr().(*net.UDPAddr)

	f.seed(nil)
	for _, chain := range []string{"OUTPUT", "INPUT"} {
		require.NoError(t, f.ipt.ChangePolicy("filter", chain, "DROP"))
	}
	f.sync(f.start(nil, true, false))
	f.assertPlaced()

	// A local OUTPUT drop is reported synchronously to the sender.
	_, err = conn.WriteToUDP([]byte("unmarked"), dst)
	require.ErrorIs(t, err, syscall.EPERM)
	for _, chain := range []string{"OUTPUT", "INPUT"} {
		require.NoError(t, f.ipt.Append("mangle", chain,
			"-p", "udp", "-j", "MARK", "--set-xmark", "0x20000/0x20000"))
	}
	f.checkLoopbackUDP(conn, dst, true)

	// Clear the verdict on ingress only. OUTPUT must still succeed.
	require.NoError(t, f.ipt.Replace("mangle", "INPUT", 1,
		"-p", "udp", "-j", "MARK", "--set-xmark", "0/0x20000"))
	f.checkLoopbackUDP(conn, dst, false)

	// kube-proxy must still be able to veto marked traffic before the deferred ACCEPT.
	require.NoError(t, f.ipt.Append("filter", "KUBE-SERVICES", "-p", "udp", "-j", "DROP"))
	_, err = conn.WriteToUDP([]byte("proxy"), dst)
	require.ErrorIs(t, err, syscall.EPERM)
}

func (f *tDeferFixture) checkLoopbackUDP(conn *net.UDPConn, dst *net.UDPAddr, deliver bool) {
	f.t.Helper()
	_, err := conn.WriteToUDP([]byte("probe"), dst)
	require.NoError(f.t, err)
	require.NoError(f.t, conn.SetReadDeadline(time.Now().Add(time.Second)))
	var buf [32]byte
	n, err := conn.Read(buf[:])
	if !deliver {
		require.ErrorIs(f.t, err, os.ErrDeadlineExceeded)
		return
	}
	require.NoError(f.t, err)
	require.Equal(f.t, "probe", string(buf[:n]))
}

// tFlowDefaultDeny covers the tail chain with --netpol-default-deny: marked packets return before the deny rules.
func tFlowDefaultDeny(f *tDeferFixture) {
	f.requireIPSet()
	f.seed(nil)
	npc := f.start(nil, true, true)
	f.sync(npc)

	f.assertChainPlacement()
	cidr := tDeferPodCIDRs[f.family]
	ipSet := npc.ipSetHandlers[f.family].Name(kubeLocalPodsIPSetName)
	wantTail := [][]string{
		{"-s " + cidr, "reject unprogrammed local pod", "--match-set " + ipSet + " src", "-j REJECT"},
		{"-d " + cidr, "reject unprogrammed local pod", "--match-set " + ipSet + " dst", "-j REJECT"},
		{"accept netpol-ok", "--mark 0x20000/0x20000", "-j RETURN"},
		{"-s " + cidr, "reject pre-netpol (default-deny)", "-j REJECT"},
		{"-d " + cidr, "reject pre-netpol (default-deny)", "-j REJECT"},
	}
	rules := f.rules(kubeTailNetpolChain)
	if !assert.Len(f.t, rules, len(wantTail), "unexpected rules in %s", kubeTailNetpolChain) {
		f.dump()
		return
	}
	for i, needles := range wantTail {
		for _, needle := range needles {
			if !assert.Contains(f.t, rules[i], needle, "rule %d of %s", i+1, kubeTailNetpolChain) {
				f.dump()
			}
		}
	}
}

// tFlowRaceFirstInsert prepends a KUBE jump right after the controller reads FORWARD, before its first insert.
func tFlowRaceFirstInsert(f *tDeferFixture) {
	f.seed(nil)
	npc := f.start(nil, true, false)
	f.inject(npc, tRaceHooks{listed: f.once(func() { f.prepend("KUBE-NEW") })})

	assert.True(f.t, npc.ensureDeferredAccept(f.family))
	f.assertLabels("FORWARD", []string{"KUBE-NEW", "KUBE-ROUTER-FORWARD", "KUBE-PROXY-FIREWALL", "KUBE-FORWARD",
		"KUBE-SERVICES", tDeferOurs, "DROP", "ACCEPT"})
	f.assertSettles(npc, []string{"KUBE-ROUTER-FORWARD", "KUBE-NEW", "KUBE-PROXY-FIREWALL", "KUBE-FORWARD",
		"KUBE-SERVICES", tDeferOurs, "DROP", "ACCEPT"})
}

// tFlowRacePlaced prepends after the read of a placed ACCEPT, then of one that a new KUBE jump below must move.
func tFlowRacePlaced(f *tDeferFixture) {
	f.seed(nil)
	rec := &tWriteRecorder{}
	npc := f.start(rec, true, false)
	f.sync(npc)
	f.assertPlaced()

	if f.step("in place") {
		rec.builtin = nil
		f.inject(npc, tRaceHooks{listed: f.once(func() { f.prepend("KUBE-P0") })})
		assert.True(f.t, npc.ensureDeferredAccept(f.family))
		assert.Empty(f.t, rec.builtin, "an ACCEPT in place was rewritten")
		f.assertLabels("FORWARD", []string{"KUBE-P0", "KUBE-ROUTER-FORWARD", "KUBE-PROXY-FIREWALL", "KUBE-FORWARD",
			"KUBE-SERVICES", tDeferOurs, "DROP", "ACCEPT"})
	}

	if f.step("moving") {
		require.NoError(f.t, f.ipt.NewChain("filter", "KUBE-LATE"))
		require.NoError(f.t, f.ipt.Insert("filter", "FORWARD", slices.Index(f.labels("FORWARD"), tDeferOurs)+2,
			"-j", "KUBE-LATE"))
		f.inject(npc, tRaceHooks{listed: f.once(func() { f.prepend("KUBE-P1") })})
		assert.True(f.t, npc.ensureDeferredAccept(f.family))
		f.assertLabels("FORWARD", []string{"KUBE-P1", "KUBE-P0", "KUBE-ROUTER-FORWARD", "KUBE-PROXY-FIREWALL",
			"KUBE-FORWARD", "KUBE-SERVICES", "KUBE-LATE", tDeferOurs, "DROP", "ACCEPT"})
	}

	if f.step("settles") {
		f.assertSettles(npc, []string{"KUBE-ROUTER-FORWARD", "KUBE-P1", "KUBE-P0", "KUBE-PROXY-FIREWALL",
			"KUBE-FORWARD", "KUBE-SERVICES", "KUBE-LATE", tDeferOurs, "DROP", "ACCEPT"})
	}
}

// tFlowRaceForeignDelete removes a rule above KUBE-SERVICES right after the read; the ACCEPT must not land after DROP.
func tFlowRaceForeignDelete(f *tDeferFixture) {
	foreign := []string{"-m", "comment", "--comment", "foreign", "-j", "ACCEPT"}
	f.seed(map[string][]string{"FORWARD": {strings.Join(foreign, " "), "-j KUBE-SERVICES", tHostTerminal}})
	npc := f.start(nil, true, false)
	f.inject(npc, tRaceHooks{listed: f.once(func() {
		require.NoError(f.t, f.ipt.Delete("filter", "FORWARD", foreign...))
	})})

	assert.True(f.t, npc.ensureDeferredAccept(f.family))
	want := []string{"KUBE-ROUTER-FORWARD", "KUBE-SERVICES", tDeferOurs, "DROP"}
	f.assertLabels("FORWARD", want)
	f.assertSettles(npc, want)
}

// tFlowRacePersistent prepends before both writes of a sync: the family keeps the inline ACCEPT, the next sync recovers.
func tFlowRacePersistent(f *tDeferFixture) {
	f.seed(nil)
	npc := f.start(nil, true, false)
	writes := 0
	f.inject(npc, tRaceHooks{write: func() {
		if writes++; writes <= 2 {
			f.prepend(fmt.Sprintf("KUBE-P%d", writes))
		}
	}})

	f.sync(npc)
	assert.Equal(f.t, 2, writes, "writes of the deferred ACCEPT to FORWARD")
	f.assertLabels("FORWARD", []string{"KUBE-P2", "KUBE-P1", "KUBE-ROUTER-FORWARD", "KUBE-PROXY-FIREWALL",
		"KUBE-FORWARD", tDeferOurs, "KUBE-SERVICES", "DROP", "ACCEPT"})
	for _, chain := range tBuiltinChains {
		labels := f.labels(defaultChains[chain.name])
		assert.Equal(f.t, tDeferInline, labels[len(labels)-1], "the inline ACCEPT in %s", defaultChains[chain.name])
	}

	f.assertSettles(npc, []string{"KUBE-ROUTER-FORWARD", "KUBE-P2", "KUBE-P1", "KUBE-PROXY-FIREWALL", "KUBE-FORWARD",
		"KUBE-SERVICES", tDeferOurs, "DROP", "ACCEPT"})
	for _, chain := range tBuiltinChains {
		assert.NotContains(f.t, f.labels(defaultChains[chain.name]), tDeferInline, "inline ACCEPT in %s",
			defaultChains[chain.name])
	}
}

// tFlowLookalikes seeds rules that share our comment but not our id: enable, disable and Cleanup leave them alone.
func tFlowLookalikes(f *tDeferFixture) {
	const mark = ` -m mark --mark 0x20000/0x20000 -j ACCEPT`
	lookalikes := []string{
		`-m comment --comment "` + deferAcceptComment + ` - AAAAAAAAAAAAAAAA"` + mark,
		`-p udp -m comment --comment "` + deferAcceptComment + ` - BBBBBBBBBBBBBBBB"` + mark,
	}
	f.seed(map[string][]string{"FORWARD": append(slices.Clone(tBuiltinChains[1].seed), lookalikes...)})
	placed := append(slices.Clone(tBuiltinChains[1].placed), tDeferLookalike, tDeferLookalike)

	if f.step("enable") {
		f.sync(f.start(nil, true, false))
		f.assertLabels("FORWARD", placed)
	}
	if f.step("disable") {
		f.sync(f.start(nil, false, false))
		f.assertLabels("FORWARD", tWithout(placed, tDeferOurs))
	}
	if f.step("Cleanup") {
		f.start(nil, false, false).Cleanup()
		f.assertLabels("FORWARD", tWithout(tWithout(placed, tDeferOurs), "KUBE-ROUTER-FORWARD"))
	}
}

// tFlowConflict seeds a foreign rule with our exact comment and id: the family keeps the inline ACCEPT, the rule stays.
func tFlowConflict(f *tDeferFixture) {
	conflict := "-p udp " + strings.TrimPrefix(deferAcceptLine("FORWARD"), "-A FORWARD ")
	f.seed(map[string][]string{"FORWARD": {"-j KUBE-SERVICES", conflict, tHostTerminal}})
	want := []string{"KUBE-ROUTER-FORWARD", "KUBE-SERVICES", tDeferLookalike, "DROP"}

	if f.step("enable") {
		f.sync(f.start(nil, true, false))
		f.assertLabels("FORWARD", want)
		labels := f.labels(kubeForwardChainName)
		assert.Equal(f.t, tDeferInline, labels[len(labels)-1], "the inline ACCEPT in %s", kubeForwardChainName)
	}
	if f.step("disable and Cleanup") {
		f.sync(f.start(nil, false, false))
		f.assertLabels("FORWARD", want)
		f.start(nil, false, false).Cleanup()
		f.assertLabels("FORWARD", want[1:])
	}
}

// tDeferFixture drives one controller at a time; steps are not subtests, which run on a thread without the namespace.
type tDeferFixture struct {
	t        *testing.T
	family   v1.IPFamily
	ipt      *iptables.IPTables
	stepName string
}

// step starts the named step of a flow, unless an earlier one failed, as the steps build on each other
func (f *tDeferFixture) step(name string) bool {
	f.t.Helper()
	if f.t.Failed() {
		return false
	}
	f.stepName = name
	f.t.Logf("step: %s", name)
	return true
}

// seed loads what kube-proxy and the host have in the built-in chains: the default seed unless override has the chain.
func (f *tDeferFixture) seed(override map[string][]string) {
	f.t.Helper()
	var payload strings.Builder
	payload.WriteString("*filter\n")
	for _, chain := range tForeignKubeChains {
		payload.WriteString(":" + chain + " - [0:0]\n")
	}
	for _, chain := range tBuiltinChains {
		rules := chain.seed
		if replacement, ok := override[chain.name]; ok {
			rules = replacement
		}
		for _, rule := range rules {
			payload.WriteString("-A " + chain.name + " " + rule + "\n")
		}
	}
	payload.WriteString("COMMIT\n")
	require.NoError(f.t, utils.NewIPTablesSaveRestore(f.family).Restore("filter", []byte(tFamilyFixture(f.family,
		payload.String()))), "failed to seed the built-in chains")
}

// start returns a new controller process after Run()'s setup; its writes go through rec unless that is nil.
func (f *tDeferFixture) start(rec *tWriteRecorder, deferAccept, defaultDeny bool) *NetworkPolicyControllerIptables {
	f.t.Helper()
	npc := tNewController(f.t, f.family)
	ranges, err := svcip.NewValidator(svcip.Config{
		ClusterIPCIDRs: []string{tDeferSvcCIDRs[f.family]},
		EnableIPv4:     f.family == v1.IPv4Protocol,
		EnableIPv6:     f.family == v1.IPv6Protocol,
	})
	require.NoError(f.t, err)
	npc.ipRanges = ranges
	npc.serviceNodePortRange = "30000:32767"
	npc.krNode = &utils.KRNode{NodeName: "node"}
	npc.ipsetMutex = &sync.Mutex{}
	npc.podLister = cache.NewIndexer(cache.MetaNamespaceKeyFunc, cache.Indexers{})
	npc.npLister = cache.NewIndexer(cache.MetaNamespaceKeyFunc, cache.Indexers{})
	npc.nsLister = cache.NewIndexer(cache.MetaNamespaceKeyFunc, cache.Indexers{})
	npc.deferAccept = deferAccept
	npc.defaultDeny = defaultDeny
	npc.ipSetHandlers = map[v1.IPFamily]utils.IPSetHandler{}
	if defaultDeny {
		ipSet, err := utils.NewIPSet(f.family == v1.IPv6Protocol)
		require.NoError(f.t, err)
		npc.ipSetHandlers[f.family] = ipSet
		npc.podCIDRs = map[v1.IPFamily][]string{f.family: {tDeferPodCIDRs[f.family]}}
	}
	if rec != nil {
		writer := tRecordingWriter{IPTablesHandler: npc.iptablesCmdHandlers[f.family],
			IPTablesSaveRestorer: npc.iptablesSaveRestore[f.family], rec: rec}
		npc.iptablesCmdHandlers[f.family], npc.iptablesSaveRestore[f.family] = writer, writer
	}

	require.NoError(f.t, npc.ensureTopLevelChains())
	npc.ensureDefaultNetworkPolicyChain()
	npc.ensureCommonPolicyChain()
	npc.ensureDefaultTailChain()
	return npc
}

// sync runs a full sync of the controller, with no policies and no pods
func (f *tDeferFixture) sync(npc *NetworkPolicyControllerIptables) {
	f.t.Helper()
	require.NoError(f.t, npc.fullPolicySync())
}

// requireIPSet skips the test unless ipsets exist and iptables can match on them
func (f *tDeferFixture) requireIPSet() {
	f.t.Helper()
	if _, err := exec.LookPath("ipset"); err != nil {
		f.t.Skip("Test requires ipset in PATH.")
	}
	const probe = "kr-defer-probe"
	create := []string{"create", probe, "hash:ip"}
	if f.family == v1.IPv6Protocol {
		create = append(create, "family", "inet6")
	}
	if out, err := exec.CommandContext(f.t.Context(), "ipset", create...).CombinedOutput(); err != nil {
		f.t.Skipf("ipsets can't be created here: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	spec := []string{"-m", "set", "--match-set", probe, "src", "-j", "ACCEPT"}
	matchErr := f.ipt.Append("filter", "OUTPUT", spec...)
	if matchErr == nil {
		require.NoError(f.t, f.ipt.Delete("filter", "OUTPUT", spec...))
	}
	require.NoError(f.t, exec.CommandContext(f.t.Context(), "ipset", "destroy", probe).Run())
	if matchErr != nil {
		f.t.Skipf("iptables can't match on ipsets here: %v", matchErr)
	}
}

// rules returns the rules of chain in iptables -S form, without the chain's policy or declaration
func (f *tDeferFixture) rules(chain string) []string {
	f.t.Helper()
	exists, err := f.ipt.ChainExists("filter", chain)
	require.NoError(f.t, err)
	if !exists {
		return nil
	}
	listing, err := f.ipt.List("filter", chain)
	require.NoError(f.t, err, "failed to list chain %s", chain)
	return slices.DeleteFunc(listing, func(rule string) bool { return !strings.HasPrefix(rule, "-A ") })
}

// labels returns each rule's jump target in order, or OURS and INLINE-ACCEPT for the two netpol-ok ACCEPT rules.
func (f *tDeferFixture) labels(chain string) []string {
	f.t.Helper()
	rules := f.rules(chain)
	labels := make([]string, len(rules))
	for i, rule := range rules {
		labels[i] = tLabel(rule)
	}
	return labels
}

func tLabel(rule string) string {
	fields := strings.Fields(rule)
	switch {
	case len(fields) > 1 && strings.TrimSpace(rule) == deferAcceptLine(fields[1]):
		return tDeferOurs
	case strings.Contains(rule, deferAcceptComment):
		return tDeferLookalike
	case strings.Contains(rule, tInlineAcceptComment):
		return tDeferInline
	}
	for i := len(fields) - 2; i >= 0; i-- {
		if fields[i] == "-j" {
			return fields[i+1]
		}
	}
	return ""
}

func (f *tDeferFixture) snapshot() map[string][]string {
	f.t.Helper()
	rules := map[string][]string{}
	for _, chain := range tBuiltinChains {
		rules[chain.name] = f.rules(chain.name)
	}
	return rules
}

func (f *tDeferFixture) dump() {
	f.t.Helper()
	chains, err := f.ipt.ListChains("filter")
	require.NoError(f.t, err)
	slices.Sort(chains)
	var table strings.Builder
	for _, chain := range chains {
		listing, err := f.ipt.List("filter", chain)
		require.NoError(f.t, err)
		table.WriteString(strings.Join(listing, "\n") + "\n")
	}
	f.t.Logf("filter table:\n%s", table.String())
}

func (f *tDeferFixture) assertLabels(chain string, want []string) {
	f.t.Helper()
	if !assert.Equal(f.t, want, f.labels(chain), "%s: unexpected rules in %s", f.stepName, chain) {
		f.dump()
	}
}

// assertPlaced checks a sync with the flag: ACCEPT in the built-in chains, none in kube-router's, tail chain returning.
func (f *tDeferFixture) assertPlaced() {
	f.t.Helper()
	f.assertChainPlacement()
	tail := f.rules(kubeTailNetpolChain)
	if assert.NotEmpty(f.t, tail, "rules in %s", kubeTailNetpolChain) {
		assert.Contains(f.t, tail[0], "--mark 0x20000/0x20000", "first rule of %s", kubeTailNetpolChain)
		assert.Equal(f.t, "RETURN", tLabel(tail[0]), "target of the mark rule in %s", kubeTailNetpolChain)
	}
}

// With default-deny enabled, local pod checks precede the mark rule in the tail chain.
// Check the shared placement here and leave the tail order to each flow.
func (f *tDeferFixture) assertChainPlacement() {
	f.t.Helper()
	for _, chain := range tBuiltinChains {
		f.assertLabels(chain.name, chain.placed)
		rules := f.rules(chain.name)
		if ours := slices.Index(f.labels(chain.name), tDeferOurs); ours >= 0 {
			assert.Contains(f.t, rules[ours], "-m mark --mark 0x20000/0x20000 -j ACCEPT", "the deferred ACCEPT in %s",
				chain.name)
		}
		labels := f.labels(defaultChains[chain.name])
		assert.NotContains(f.t, labels, tDeferInline, "inline ACCEPT in %s", defaultChains[chain.name])
		assert.NotContains(f.t, labels, "ACCEPT", "ACCEPT in %s", defaultChains[chain.name])
		if assert.NotEmpty(f.t, labels, "rules in %s", defaultChains[chain.name]) {
			assert.Equal(f.t, kubeTailNetpolChain, labels[len(labels)-1], "last rule of %s", defaultChains[chain.name])
		}
	}
}

// assertBaseline checks a sync without the flag: the ACCEPT inline, behind the jump to the tail chain.
func (f *tDeferFixture) assertBaseline() {
	f.t.Helper()
	for _, chain := range tBuiltinChains {
		labels := f.labels(defaultChains[chain.name])
		if assert.GreaterOrEqual(f.t, len(labels), 2, "rules in %s", defaultChains[chain.name]) {
			assert.Equal(f.t, []string{kubeTailNetpolChain, tDeferInline}, labels[len(labels)-2:],
				"last rules of %s", defaultChains[chain.name])
		}
	}
	tail := f.rules(kubeTailNetpolChain)
	if assert.NotEmpty(f.t, tail, "rules in %s", kubeTailNetpolChain) {
		assert.Equal(f.t, "ACCEPT", tLabel(tail[0]), "target of the mark rule in %s", kubeTailNetpolChain)
	}
}

// missingAccepts returns the built-in chains where policy-compliant traffic has no ACCEPT, in the chain or inline.
func (f *tDeferFixture) missingAccepts() []string {
	var missing []string
	for _, chain := range tBuiltinChains {
		if !slices.Contains(f.labels(chain.name), tDeferOurs) &&
			!slices.Contains(f.labels(defaultChains[chain.name]), tDeferInline) {
			missing = append(missing, chain.name)
		}
	}
	return missing
}

// newGapRecorder records the moments before a write when a chain lacks an ACCEPT; start from a state with one in each.
func (f *tDeferFixture) newGapRecorder() *tWriteRecorder {
	rec := &tWriteRecorder{}
	rec.before = func() {
		rec.checks++
		if missing := f.missingAccepts(); len(missing) > 0 {
			rec.gaps = append(rec.gaps, missing)
		}
	}
	return rec
}

func (f *tDeferFixture) assertNoGap(rec *tWriteRecorder) {
	f.t.Helper()
	assert.NotZero(f.t, rec.checks, "the writes were never checked")
	assert.Empty(f.t, rec.gaps, "chains that had no ACCEPT for policy-compliant traffic before a write")
	assert.Empty(f.t, f.missingAccepts(), "chains that have no ACCEPT for policy-compliant traffic")
}

// tWriteRecorder notes writes to the built-in chains and runs before ahead of each write to them or to kube-router's.
type tWriteRecorder struct {
	builtin []string
	before  func()
	checks  int
	gaps    [][]string
}

var tBuiltinRestoreLine = regexp.MustCompile(`(?m)^(?:-[AIDRFXN] |:)(?:INPUT|FORWARD|OUTPUT)\b.*$`)

func (r *tWriteRecorder) write(chain, what string) {
	builtin := slices.ContainsFunc(tBuiltinChains, func(c tBuiltinChain) bool { return c.name == chain })
	if !builtin && !strings.HasPrefix(chain, "KUBE-ROUTER-") {
		return
	}
	if r.before != nil {
		r.before()
	}
	if builtin {
		r.builtin = append(r.builtin, what)
	}
}

func (r *tWriteRecorder) restore(payload []byte) {
	if r.before != nil {
		r.before()
	}
	r.builtin = append(r.builtin, tBuiltinRestoreLine.FindAllString(string(payload), -1)...)
}

// tRecordingWriter passes every call to the real iptables and records the writes
type tRecordingWriter struct {
	utils.IPTablesHandler
	utils.IPTablesSaveRestorer
	rec *tWriteRecorder
}

func (w tRecordingWriter) Insert(table, chain string, pos int, spec ...string) error {
	w.rec.write(chain, fmt.Sprintf("-I %s %d %s", chain, pos, strings.Join(spec, " ")))
	return w.IPTablesHandler.Insert(table, chain, pos, spec...)
}

func (w tRecordingWriter) Append(table, chain string, spec ...string) error {
	w.rec.write(chain, "-A "+chain+" "+strings.Join(spec, " "))
	return w.IPTablesHandler.Append(table, chain, spec...)
}

func (w tRecordingWriter) AppendUnique(table, chain string, spec ...string) error {
	w.rec.write(chain, "-A "+chain+" "+strings.Join(spec, " "))
	return w.IPTablesHandler.AppendUnique(table, chain, spec...)
}

func (w tRecordingWriter) Delete(table, chain string, spec ...string) error {
	w.rec.write(chain, "-D "+chain+" "+strings.Join(spec, " "))
	return w.IPTablesHandler.Delete(table, chain, spec...)
}

func (w tRecordingWriter) DeleteIfExists(table, chain string, spec ...string) error {
	w.rec.write(chain, "-D "+chain+" "+strings.Join(spec, " "))
	return w.IPTablesHandler.DeleteIfExists(table, chain, spec...)
}

func (w tRecordingWriter) ClearChain(table, chain string) error {
	w.rec.write(chain, "-F "+chain)
	return w.IPTablesHandler.ClearChain(table, chain)
}

func (w tRecordingWriter) NewChain(table, chain string) error {
	w.rec.write(chain, "-N "+chain)
	return w.IPTablesHandler.NewChain(table, chain)
}

func (w tRecordingWriter) DeleteChain(table, chain string) error {
	w.rec.write(chain, "-X "+chain)
	return w.IPTablesHandler.DeleteChain(table, chain)
}

func (w tRecordingWriter) ClearAndDeleteChain(table, chain string) error {
	w.rec.write(chain, "-F -X "+chain)
	return w.IPTablesHandler.ClearAndDeleteChain(table, chain)
}

func (w tRecordingWriter) Restore(table string, payload []byte) error {
	w.rec.restore(payload)
	return w.IPTablesSaveRestorer.Restore(table, payload)
}

func tWithout(labels []string, drop string) []string {
	return slices.DeleteFunc(slices.Clone(labels), func(label string) bool { return label == drop })
}

func tCountPrefix(lines []string, prefix string) int {
	count := 0
	for _, line := range lines {
		if strings.HasPrefix(line, prefix) {
			count++
		}
	}
	return count
}

// tRaceHooks run real iptables changes from inside the controller's calls: listed after it lists FORWARD,
// write before it writes the deferred ACCEPT to FORWARD.
type tRaceHooks struct {
	listed, write func()
}

type tRaceWriter struct {
	utils.IPTablesHandler
	utils.IPTablesSaveRestorer
	hooks tRaceHooks
}

func (w tRaceWriter) List(table, chain string) ([]string, error) {
	rules, err := w.IPTablesHandler.List(table, chain)
	if chain == "FORWARD" && w.hooks.listed != nil {
		w.hooks.listed()
	}
	return rules, err
}

func (w tRaceWriter) Insert(table, chain string, pos int, spec ...string) error {
	if chain == "FORWARD" && w.hooks.write != nil && strings.Contains(strings.Join(spec, " "), deferAcceptComment) {
		w.hooks.write()
	}
	return w.IPTablesHandler.Insert(table, chain, pos, spec...)
}

func (w tRaceWriter) Restore(table string, payload []byte) error {
	if w.hooks.write != nil && strings.Contains(string(payload), "\n-I FORWARD ") &&
		strings.Contains(string(payload), deferAcceptComment) {
		w.hooks.write()
	}
	return w.IPTablesSaveRestorer.Restore(table, payload)
}

// inject wraps the controller's handlers, keeping any recorder below them
func (f *tDeferFixture) inject(npc *NetworkPolicyControllerIptables, hooks tRaceHooks) {
	w := tRaceWriter{IPTablesHandler: npc.iptablesCmdHandlers[f.family],
		IPTablesSaveRestorer: npc.iptablesSaveRestore[f.family], hooks: hooks}
	npc.iptablesCmdHandlers[f.family], npc.iptablesSaveRestore[f.family] = w, w
}

func (f *tDeferFixture) once(change func()) func() {
	done := false
	return func() {
		if !done {
			done = true
			change()
		}
	}
}

// prepend puts a jump to a new KUBE chain at the top of FORWARD, as kube-proxy does
func (f *tDeferFixture) prepend(chain string) {
	require.NoError(f.t, f.ipt.NewChain("filter", chain))
	require.NoError(f.t, f.ipt.Insert("filter", "FORWARD", 1, "-j", chain))
}

// assertSettles runs a full sync, which puts the router jump back on top, then checks that the next one writes nothing.
func (f *tDeferFixture) assertSettles(npc *NetworkPolicyControllerIptables, forward []string) {
	f.t.Helper()
	f.sync(npc)
	rec := &tWriteRecorder{}
	w := tRecordingWriter{IPTablesHandler: npc.iptablesCmdHandlers[f.family],
		IPTablesSaveRestorer: npc.iptablesSaveRestore[f.family], rec: rec}
	npc.iptablesCmdHandlers[f.family], npc.iptablesSaveRestore[f.family] = w, w
	f.sync(npc)
	assert.Empty(f.t, rec.builtin, "a stable sync wrote to the built-in chains")
	f.assertLabels("FORWARD", forward)
	for _, chain := range tBuiltinChains {
		if chain.name != "FORWARD" {
			f.assertLabels(chain.name, chain.placed)
		}
	}
}
