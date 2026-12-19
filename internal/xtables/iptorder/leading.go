// Package iptorder keeps our iptables rules in order in chains that other programs also write to
package iptorder

import (
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/coreos/go-iptables/iptables"
	"k8s.io/klog/v2"
)

// Lister lists the rules of a chain the way that iptables -S does
type Lister interface {
	List(table, chain string) ([]string, error)
}

// Restorer applies data to a table in one transaction, without flushing the chains that data doesn't declare
type Restorer interface {
	Restore(table string, data []byte) error
}

// Rule is a rule that we can find again in a chain, no matter where it is
type Rule struct {
	// Spec is everything that comes after "-A CHAIN"
	Spec string
	// ID is the comment match that identifies the rule, any rule in the chain that contains it is ours
	ID string
}

// NewRule returns ruleSpec with an ID added to its comment, which is a hash of the chain and the rest of the rule.
// NewRule returns an error if ruleSpec lacks --comment or its argument.
//
// IMPORTANT: this is how we find rules that an older version left behind, so changing how the ID is built or anything
// in an existing ruleSpec leaves the old rule in place on upgrade.
func NewRule(chain string, ruleSpec ...string) (Rule, error) {
	flagIndex := slices.Index(ruleSpec, "--comment")
	if flagIndex < 0 || flagIndex+1 >= len(ruleSpec) {
		return Rule{}, fmt.Errorf("rule for chain %s requires --comment followed by an argument", chain)
	}
	commentIndex := flagIndex + 1
	hash := sha256.Sum256([]byte(chain + strings.Join(ruleSpec, "")))
	comment := strconv.Quote(ruleSpec[commentIndex] + " - " + base32.StdEncoding.EncodeToString(hash[:])[:16])
	ruleSpec = slices.Clone(ruleSpec)
	ruleSpec[commentIndex] = comment
	return Rule{Spec: strings.Join(ruleSpec, " "), ID: " --comment " + comment + " "}, nil
}

// Matches returns whether savedRule, as iptables -S or iptables-save print it, is this rule
func (r Rule) Matches(savedRule string) bool {
	return strings.Contains(savedRule, r.ID)
}

// Leading is a set of rules in one table that have to come before all of the other rules in their chains
type Leading struct {
	Table string
	// Chains are our own chains, which are created if they don't exist
	Chains []string
	// Rules has the first rules of each chain, in order
	Rules map[string][]Rule
}

// Ensure puts the rules in place with a single restore, unless what read returns shows that they already are. It
// returns whether it changed anything. read has to return at least the chains in Chains and Rules, see List.
func (l Leading) Ensure(read func() (string, error), restorer Restorer) (bool, error) {
	// Another program can delete one of our rules between the read and the restore, which fails the restore
	const maxAttempts = 3
	var err error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		var saved string
		if saved, err = read(); err == nil {
			payload := l.payload(saved)
			if payload == "" {
				return false, nil
			}
			if err = restorer.Restore(l.Table, []byte(payload)); err == nil {
				return true, nil
			}
		}
		klog.Warningf("attempt %d of %d to ensure the leading rules in the %s table failed: %v", attempt, maxAttempts,
			l.Table, err)
	}
	return false, fmt.Errorf("failed to ensure the leading rules in the %s table: %w", l.Table, err)
}

// List returns only the chains in Chains and Rules, so it still works if iptables can't read a rule in another chain
func (l Leading) List(lister Lister) (string, error) {
	chains := slices.Concat(l.Chains, slices.Collect(maps.Keys(l.Rules)))
	slices.Sort(chains)
	var rules []string
	for _, chain := range slices.Compact(chains) {
		chainRules, err := lister.List(l.Table, chain)
		// We can't use ChainExists() here, for a chain that iptables can't read it says that it doesn't exist
		var iptablesErr *iptables.Error
		if errors.As(err, &iptablesErr) && iptablesErr.IsNotExist() {
			continue
		}
		if err != nil {
			return "", fmt.Errorf("failed to list rules in %s chain: %w", chain, err)
		}
		rules = append(rules, chainRules...)
	}
	return strings.Join(rules, "\n"), nil
}

// payload returns the iptables-restore input that turns saved into what we want, or "" if there's nothing to do
func (l Leading) payload(saved string) string {
	savedRules := make(map[string][]string)
	declared := make(map[string]bool)
	for line := range strings.Lines(saved) {
		line = strings.TrimSpace(line)
		fields := strings.Fields(line)
		switch {
		case strings.HasPrefix(line, ":"):
			declared[strings.TrimPrefix(fields[0], ":")] = true
		case strings.HasPrefix(line, "-N "): // iptables -S prints this instead
			declared[fields[1]] = true
		case strings.HasPrefix(line, "-A "):
			savedRules[fields[1]] = append(savedRules[fields[1]], line)
		}
	}

	var payload strings.Builder
	for _, chain := range slices.Sorted(slices.Values(l.Chains)) {
		// Only the missing ones, because declaring a chain that exists would flush it
		if !declared[chain] {
			klog.V(2).Infof("Custom chain was missing, creating: %s in %s table", chain, l.Table)
			payload.WriteString(":" + chain + " - [0:0]\n")
		}
	}
	for _, chain := range slices.Sorted(maps.Keys(l.Rules)) {
		payload.WriteString(moveToFront(chain, savedRules[chain], l.Rules[chain]))
	}
	if payload.Len() == 0 {
		return ""
	}
	return "*" + l.Table + "\n" + payload.String() + "COMMIT\n"
}

// moveToFront returns the iptables-restore lines that make want the first rules of chain, or "" if they already are
func moveToFront(chain string, savedRules []string, want []Rule) string {
	var copies []string
	inPlace := len(savedRules) >= len(want)
	for i, savedRule := range savedRules {
		if slices.ContainsFunc(want, func(rule Rule) bool { return rule.Matches(savedRule) }) {
			copies = append(copies, savedRule)
		}
		if i < len(want) && !want[i].Matches(savedRule) {
			inPlace = false
		}
	}
	if inPlace && len(copies) == len(want) {
		return ""
	}

	klog.V(2).Infof("Moving %d rules to the front of chain %s, replacing %d existing copies", len(want), chain,
		len(copies))
	var lines strings.Builder
	for _, savedRule := range copies {
		lines.WriteString("-D" + strings.TrimPrefix(savedRule, "-A") + "\n")
	}
	// Prepending in reverse order means that we never need a rule number, which another program could make stale
	for _, rule := range slices.Backward(want) {
		lines.WriteString("-I " + chain + " " + rule.Spec + "\n")
	}
	return lines.String()
}
