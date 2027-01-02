package verify

import (
	"context"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// planText writes down what a seed decides.
func planText(c *chain, seed int64) (order []string, text string) {
	p := c.plan(slices.Clone(c.steps), seed)
	for _, st := range p.order {
		order = append(order, st.Name)
	}
	return order, fmt.Sprintf("%s %s %d", strings.Join(order, ","), p.fault, p.k)
}

func TestChainPlanFollowsSeedAndDependencies(t *testing.T) {
	tests := []struct {
		name      string
		dependsOn []*[]string // of the steps a, b, c
		orders    []string
	}{
		{"nothing declared keeps the file order", []*[]string{nil, nil, nil}, []string{"a,b,c"}},
		{"all free", []*[]string{{}, {}, {}}, []string{"a,b,c", "a,c,b", "b,a,c", "b,c,a", "c,a,b", "c,b,a"}},
		{"c needs a", []*[]string{{}, {}, {"a"}}, []string{"a,b,c", "a,c,b", "b,a,c"}},
		{"only c is free", []*[]string{nil, nil, {}}, []string{"a,b,c", "a,c,b", "c,a,b"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := openChain(t, honestSteps(t)...)
			for i, deps := range tc.dependsOn {
				c.steps[i].DependsOn = deps
			}
			seen := map[string]bool{}
			for seed := range int64(200) {
				order, first := planText(c, seed)
				seen[strings.Join(order, ",")] = true
				if _, second := planText(c, seed); second != first {
					t.Fatalf("seed %d planned %q, then %q", seed, first, second)
				}
			}
			var got []string
			for order := range seen {
				got = append(got, order)
			}
			slices.Sort(got)
			if !reflect.DeepEqual(got, tc.orders) {
				t.Fatalf("orders = %v, want %v", got, tc.orders)
			}
			if c.steps[0].Name != "a" || c.steps[0].seq != 1 {
				t.Fatalf("planning left the chain reordered")
			}
		})
	}
}

func TestChainPlanKeepsTheGatedStepLast(t *testing.T) {
	c := openChain(t, honestSteps(t)...)
	free := []string{}
	for _, st := range c.steps {
		st.DependsOn = &free
	}
	c.steps[2].manifest.Spec.Reversibility = "irreversible"
	for seed := range int64(50) {
		if order, _ := planText(c, seed); order[2] != "c" {
			t.Fatalf("seed %d moved the gated step: %v", seed, order)
		}
	}
}

// trialRows runs trials over three independent steps; the first one has a broken undo.
func trialRows(t *testing.T, trials int, seed int64) []string {
	t.Helper()
	steps := honestSteps(t)
	steps[0].forward, steps[0].undo = addBody, `{"add":0}`
	var cfg []ChainStep
	for i, s := range steps {
		st := s.write(t, string(rune('a'+i)))
		st.DependsOn = &[]string{}
		cfg = append(cfg, st)
	}
	rep, err := Run(context.Background(), Options{ChainPath: writeChain(t, cfg...), ChainTrials: trials, Seed: seed})
	if err != nil {
		t.Fatal(err)
	}
	var rows []string
	for _, p := range rep.Phases {
		// Targets count their reads and every run has its own keys, so keep the parts
		// of the row that the seed decides.
		order, _, _ := strings.Cut(p.Detail, ":")
		rows = append(rows, fmt.Sprintf("%s %s %s", p.Phase, p.Status, order))
		if p.Status == StatusFail && !strings.Contains(p.Detail, "reproduce with --trials 1 --seed ") {
			t.Fatalf("%s does not name its seed: %s", p.Phase, p.Detail)
		}
	}
	return rows
}

func TestChainTrialReplaysFromItsSeed(t *testing.T) {
	const trials, seed = 6, 11
	all := trialRows(t, trials, seed)
	if len(all) != trials {
		t.Fatalf("got %d rows, want %d", len(all), trials)
	}
	failed := 0
	for i, row := range all {
		if !strings.Contains(row, string(StatusFail)) {
			continue
		}
		failed++
		if got := trialRows(t, 1, seed+int64(i)); got[0] != row {
			t.Fatalf("seed %d replayed as %q, first run %q", seed+i, got[0], row)
		}
	}
	if failed == 0 {
		t.Fatalf("no trial caught the broken undo: %v", all)
	}
}

func TestChainDependsOnMustNameAnEarlierStep(t *testing.T) {
	target := newChainTarget(t)
	first, second := testStep{target: target}.write(t, "first"), testStep{target: target}.write(t, "second")
	first.DependsOn = &[]string{"second"}
	_, err := LoadChain(writeChain(t, first, second))
	if err == nil || !strings.Contains(err.Error(), `dependsOn "second", which is not an earlier step`) {
		t.Fatalf("got %v", err)
	}
}
