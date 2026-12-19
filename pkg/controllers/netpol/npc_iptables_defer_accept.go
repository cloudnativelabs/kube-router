package netpol

import (
	"bytes"
	"errors"
	"fmt"
	"strings"

	v1core "k8s.io/api/core/v1"
	"k8s.io/klog/v2"
)

// deferAcceptComment tags our built-in copies; it must stay stable and differ from the inline ACCEPT's comment.
const deferAcceptComment = "rule to ACCEPT traffic that complies with network policies after the KUBE chains"

func deferAcceptSpec() []string {
	return []string{"-m", "comment", "--comment", deferAcceptComment,
		"-m", "mark", "--mark", "0x20000/0x20000", "-j", "ACCEPT"}
}

func isDeferAcceptRule(rule string) bool {
	return strings.HasPrefix(rule, "-A ") && strings.Contains(rule, ` --comment "`+deferAcceptComment+` - `)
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

// deferAcceptPosition is the position after the last -j KUBE-* rule, counted without our own copies.
func deferAcceptPosition(listing []string) int {
	count, last := 0, 0
	for _, rule := range listing {
		if !strings.HasPrefix(rule, "-A ") || isDeferAcceptRule(rule) {
			continue
		}
		count++
		if strings.HasPrefix(jumpTarget(rule), "KUBE-") {
			last = count
		}
	}
	return last + 1
}

// ensureDeferredAccept places the ACCEPT after the last KUBE-* jump in all three chains; true only if all are in place.
func (npc *NetworkPolicyControllerIptables) ensureDeferredAccept(family v1core.IPFamily) bool {
	placed := true
	for builtinChain := range defaultChains {
		rules, err := npc.iptablesCmdHandlers[family].List("filter", builtinChain)
		if err == nil {
			err = npc.ensureRuleAtPosition(family, builtinChain, deferAcceptPosition(rules), deferAcceptSpec())
		}
		if err != nil {
			klog.Errorf("failed to place the deferred ACCEPT in %s for %s, keeping the inline ACCEPT: %v",
				builtinChain, family, err)
			placed = false
		}
	}
	return placed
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

// removeDeferredAccept deletes our copies by full spec, one --noflush restore per IP family.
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
			for _, rule := range rules {
				if isDeferAcceptRule(rule) {
					payload.WriteString("-D" + strings.TrimPrefix(rule, "-A") + "\n")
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
