package netpol

import (
	"bytes"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"

	v1core "k8s.io/api/core/v1"
	"k8s.io/klog/v2"
)

// deferAcceptComment names KUBE-ROUTER so that a manual "grep -v KUBE-ROUTER" cleanup also drops our copies.
const deferAcceptComment = "KUBE-ROUTER deferred ACCEPT of traffic that complies with network policies"

func deferAcceptSpec() []string {
	return []string{"-m", "comment", "--comment", deferAcceptComment,
		"-m", "mark", "--mark", "0x20000/0x20000", "-j", "ACCEPT"}
}

// deferAcceptLine is how iptables -S prints our copy in chain; any other line with our comment is not ours.
func deferAcceptLine(chain string) string {
	spec, commentIndex, _ := decorateRuleSpec(chain, deferAcceptSpec())
	spec[commentIndex] = strconv.Quote(spec[commentIndex])
	return "-A " + chain + " " + strings.Join(spec, " ")
}

var lookalikeLogged sync.Once

// isDeferAcceptLookalike reports a rule that carries our comment but is not our exact copy; it is never touched.
func isDeferAcceptLookalike(rule string) bool {
	if !strings.Contains(rule, ` --comment "`+deferAcceptComment) {
		return false
	}
	lookalikeLogged.Do(func() {
		klog.Warningf("leaving a rule with the deferred ACCEPT comment that kube-router did not write: %s", rule)
	})
	return true
}

// dropInlineAccept strips the inline ACCEPT from a saved table, which a restore would otherwise bring back.
func dropInlineAccept(table *bytes.Buffer) {
	spec := strings.Join(inlineAcceptSpec(), " ")
	lines := strings.Split(table.String(), "\n")
	table.Reset()
	for i, line := range lines {
		if i == len(lines)-1 && line == "" {
			break
		}
		if isInlineAcceptRule(line, spec) {
			continue
		}
		table.WriteString(line + "\n")
	}
}

func isInlineAcceptRule(line, spec string) bool {
	for _, chain := range defaultChains {
		if strings.HasPrefix(line, "-A "+chain+" ") && strings.HasSuffix(strings.TrimRight(line, " "), " "+spec) {
			return true
		}
	}
	return false
}

// jumpTarget returns the -j target of an iptables rule line, ignoring anything inside quoted comments.
func jumpTarget(rule string) string {
	var unquoted strings.Builder
	quoted := false
	for i := 0; i < len(rule); i++ {
		switch c := rule[i]; {
		case c == '\\' && quoted:
			i++
		case c == '"':
			quoted = !quoted
		case !quoted:
			unquoted.WriteByte(c)
		}
	}
	fields := strings.Fields(unquoted.String())
	for i := 1; i < len(fields); i++ {
		if fields[i-1] == "-j" {
			return fields[i]
		}
	}
	return ""
}

// deferAcceptLayout returns the position right after the last -j KUBE-* rule, counted without our copies,
// and the position of our copy if there is exactly one.
func deferAcceptLayout(chain string, listing []string) (slot, current int, err error) {
	ours := deferAcceptLine(chain)
	oursComment := ours[strings.Index(ours, ` --comment "`):strings.Index(ours, ` -m mark`)]
	position, others, lastJump, copies, anchored := 0, 0, 0, 0, false
	for _, rule := range listing {
		if !strings.HasPrefix(rule, "-A ") {
			continue
		}
		position++
		rule = strings.TrimSpace(rule)
		if rule == ours {
			copies++
			current = position
			continue
		}
		// ensureRuleAtPosition would count such a rule as a copy and delete it
		if isDeferAcceptLookalike(rule) && strings.Contains(rule, oursComment+" ") {
			return 0, 0, fmt.Errorf("a foreign rule in %s carries the deferred ACCEPT's id: %s", chain, rule)
		}
		others++
		target := jumpTarget(rule)
		anchored = anchored || target == defaultChains[chain]
		if strings.HasPrefix(target, "KUBE-") {
			lastJump = others
		}
	}
	if !anchored {
		return 0, 0, fmt.Errorf("no jump to %s in %s", defaultChains[chain], chain)
	}
	if copies != 1 {
		current = 0
	}
	return lastJump + 1, current, nil
}

// ensureDeferredAccept places the ACCEPT after the last KUBE-* jump in all three chains; true only if all are in place.
func (npc *NetworkPolicyControllerIptables) ensureDeferredAccept(family v1core.IPFamily) bool {
	placed := true
	for builtinChain := range defaultChains {
		if err := npc.placeDeferredAccept(family, builtinChain); err != nil {
			klog.Errorf("failed to place the deferred ACCEPT in %s for %s, keeping the inline ACCEPT: %v",
				builtinChain, family, err)
			placed = false
		}
	}
	return placed
}

// placeDeferredAccept moves the ACCEPT and reads the chain back, as other writers can shift it in between.
func (npc *NetworkPolicyControllerIptables) placeDeferredAccept(family v1core.IPFamily, chain string) error {
	const attempts = 2
	for attempt := 0; ; attempt++ {
		rules, err := npc.iptablesCmdHandlers[family].List("filter", chain)
		if err != nil {
			return fmt.Errorf("list rules in %s chain: %w", chain, err)
		}
		slot, current, err := deferAcceptLayout(chain, rules)
		if err != nil {
			return err
		}
		if current == slot {
			return nil
		}
		if attempt == attempts {
			return fmt.Errorf("%s changed while the ACCEPT was being placed at %d, now at %d", chain, slot, current)
		}
		if err := npc.ensureRuleAtPosition(family, chain, slot, deferAcceptSpec()); err != nil {
			return err
		}
	}
}

// removeDeferredAcceptOnce deletes our leftover copies once a restore has brought the inline ACCEPT back.
func (npc *NetworkPolicyControllerIptables) removeDeferredAcceptOnce() {
	if npc.deferAccept || npc.deferAcceptRemoved {
		return
	}
	if err := npc.removeDeferredAccept(); err != nil {
		klog.Errorf("failed to remove the deferred ACCEPT rules, retrying after the next sync: %v", err)
		return
	}
	npc.deferAcceptRemoved = true
}

// removeDeferredAccept deletes our exact copies by their own spec, one --noflush restore per IP family.
func (npc *NetworkPolicyControllerIptables) removeDeferredAccept() error {
	var errs []error
	for family, handler := range npc.iptablesCmdHandlers {
		var payload strings.Builder
		for builtinChain := range defaultChains {
			rules, err := handler.List("filter", builtinChain)
			if err != nil {
				errs = append(errs, fmt.Errorf("list rules in %s chain for %s: %w", builtinChain, family, err))
				continue
			}
			ours := deferAcceptLine(builtinChain)
			for _, rule := range rules {
				if rule = strings.TrimSpace(rule); rule == ours {
					payload.WriteString("-D" + strings.TrimPrefix(ours, "-A") + "\n")
				} else {
					isDeferAcceptLookalike(rule)
				}
			}
		}
		if payload.Len() == 0 {
			continue
		}
		if err := npc.iptablesSaveRestore[family].Restore("filter",
			[]byte("*filter\n"+payload.String()+"COMMIT\n")); err != nil {
			errs = append(errs, fmt.Errorf("delete deferred ACCEPT rules for %s: %w", family, err))
		}
	}
	return errors.Join(errs...)
}
