package iptorder

import (
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
)

var quotedArgument = regexp.MustCompile(`"(?:[^"\\]|\\.)*"`)

// AfterJumps is a set of rules in one table that have to come right after the last jump to a chain with a given prefix
type AfterJumps struct {
	Table string
	// Prefix is what the names of the jump targets start with
	Prefix string
	// Rules has the rule of each chain
	Rules map[string]Rule
	// Required has the jump target that each chain must have, a rule is never placed in a chain that lacks it
	Required map[string]string
}

// Ensure puts the rules in place, unless saved shows that they already are, which is the output of iptables-save or
// iptables -S. The position is a rule number, which other programs can make stale, so a write only counts once it has
// been read back.
func (a AfterJumps) Ensure(saved string, lister Lister, restorer Restorer) error {
	const maxWrites = 2
	var writeErr error
	for writes := 0; ; writes++ {
		payload, err := a.payload(saved)
		if err != nil || payload == "" {
			return err
		}
		if writes == maxWrites {
			return errors.Join(fmt.Errorf("the rules in the %s table are still not in place after %d writes", a.Table,
				writes), writeErr)
		}
		// Another program can delete one of our rules between the read and the restore, which fails the restore
		writeErr = restorer.Restore(a.Table, []byte(payload))

		var rules []string
		for _, chain := range slices.Sorted(maps.Keys(a.Rules)) {
			chainRules, err := lister.List(a.Table, chain)
			if err != nil {
				return errors.Join(fmt.Errorf("failed to list rules in %s chain: %w", chain, err), writeErr)
			}
			rules = append(rules, chainRules...)
		}
		saved = strings.Join(rules, "\n")
	}
}

// payload returns the iptables-restore input that turns saved into what we want, or "" if there's nothing to do
func (a AfterJumps) payload(saved string) (string, error) {
	var payload strings.Builder
	for _, chain := range slices.Sorted(maps.Keys(a.Rules)) {
		rule := a.Rules[chain]
		// Positions are counted without our own copies, as those are deleted before the insert
		var copies, others, current, want int
		var required bool
		var deletes strings.Builder
		for savedRule := range strings.Lines(saved) {
			savedRule = strings.TrimSpace(savedRule)
			if !strings.HasPrefix(savedRule, "-A "+chain+" ") {
				continue
			}
			if rule.Matches(savedRule) {
				deletes.WriteString("-D" + strings.TrimPrefix(savedRule, "-A") + "\n")
				copies++
				current = others + 1
				continue
			}
			others++
			if target := jumpTarget(savedRule); strings.HasPrefix(target, a.Prefix) {
				want = others + 1
				required = required || target == a.Required[chain]
			}
		}
		if !required {
			return "", fmt.Errorf("no jump to %s in %s", a.Required[chain], chain)
		}
		if copies != 1 || current != want {
			fmt.Fprintf(&payload, "%s-I %s %d %s\n", deletes.String(), chain, want, rule.Spec)
		}
	}
	if payload.Len() == 0 {
		return "", nil
	}
	return "*" + a.Table + "\n" + payload.String() + "COMMIT\n", nil
}

// jumpTarget ignores quoted arguments, because a comment can contain anything
func jumpTarget(rule string) string {
	fields := strings.Fields(quotedArgument.ReplaceAllString(rule, `""`))
	i := slices.IndexFunc(fields, func(field string) bool { return field == "-j" || field == "-g" })
	if i < 0 || i+1 >= len(fields) {
		return ""
	}
	return fields[i+1]
}
