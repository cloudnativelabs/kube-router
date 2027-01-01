package netpol

import (
	"bytes"
	"strings"

	"github.com/cloudnativelabs/kube-router/v2/internal/xtables/iptorder"
	v1core "k8s.io/api/core/v1"
)

// deferAcceptComment is frozen like the comments in leadingRules
const deferAcceptComment = "KUBE-ROUTER deferred ACCEPT of traffic that complies with network policies"

// deferredAcceptRules returns the ACCEPT of each built-in chain
func deferredAcceptRules() (map[string]iptorder.Rule, error) {
	rules := make(map[string]iptorder.Rule, len(defaultChains))
	for builtinChain := range defaultChains {
		rule, err := iptorder.NewRule(builtinChain, "-m", "comment", "--comment", deferAcceptComment,
			"-m", "mark", "--mark", "0x20000/0x20000", "-j", "ACCEPT")
		if err != nil {
			return nil, err
		}
		rules[builtinChain] = rule
	}
	return rules, nil
}

// ensureDeferredAccept puts the ACCEPT after the last KUBE-* jump of each built-in chain. In a steady state the table
// that the sync already saved is all it needs. It can't be part of the sync's own restore: the position is a rule
// number, and a stale one would fail that restore or misplace the ACCEPT.
func (npc *NetworkPolicyControllerIptables) ensureDeferredAccept(family v1core.IPFamily) error {
	rules, err := deferredAcceptRules()
	if err != nil {
		return err
	}
	return iptorder.AfterJumps{Table: "filter", Prefix: "KUBE-", Rules: rules, Required: defaultChains}.Ensure(
		npc.filterTableRules[family].String(), npc.iptablesCmdHandlers[family], npc.iptablesSaveRestore[family])
}

// dropInlineAccept strips the inline ACCEPT from a saved table, which a restore would otherwise bring back.
func dropInlineAccept(table *bytes.Buffer) {
	spec := " " + strings.Join(inlineAcceptSpec(), " ")
	saved := table.String()
	table.Reset()
	for line := range strings.Lines(saved) {
		if !isNetpolChain(ruleChain(line)) || !strings.HasSuffix(strings.TrimSpace(line), spec) {
			table.WriteString(line)
		}
	}
}
