package verify

import (
	"context"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
)

// trialPlan is everything a trial takes from its seed.
type trialPlan struct {
	order []*chainStep
	fault string // "" if no fault can be injected in this order
	k     int    // the fault goes into the gap after step k
}

// plan derives a step order and one fault from a seed. A step stays behind the
// steps it depends on, and a step that waits for an approval stays last.
func (c *chain) plan(file []*chainStep, seed int64) trialPlan {
	rng := rand.New(rand.NewPCG(uint64(seed), 0)) //nolint:gosec // the schedule has to be reproducible
	placed := map[string]bool{}
	order := make([]*chainStep, 0, len(file))
	for len(order) < len(file) {
		var ready []*chainStep
		for i, st := range file {
			switch {
			case placed[st.Name]:
			case st.gated() && len(order) < len(file)-1:
			case st.DependsOn == nil && i > 0 && !placed[file[i-1].Name]:
			case st.DependsOn != nil && slices.ContainsFunc(*st.DependsOn, func(n string) bool { return !placed[n] }):
			default:
				ready = append(ready, st)
			}
		}
		next := ready[rng.IntN(len(ready))]
		placed[next.Name] = true
		order = append(order, next)
	}

	type point struct {
		fault string
		k     int
	}
	var points []point
	c.use(order)
	defer c.use(file)
	for k := 1; k < len(order); k++ {
		for _, fault := range []string{faultCrash, faultTimeout, faultDrift} {
			if c.skip(fault, k) == "" {
				points = append(points, point{fault, k})
			}
		}
	}
	if len(points) == 0 {
		return trialPlan{order: order}
	}
	p := points[rng.IntN(len(points))]
	return trialPlan{order: order, fault: p.fault, k: p.k}
}

// use makes order the order in which the cases run the steps.
func (c *chain) use(order []*chainStep) {
	c.steps = order
	for i, st := range order {
		st.seq = i + 1
	}
}

// runTrials runs one case per seed, starting at seed, so that a failing trial is
// repeated by a single trial with its seed.
func (c *chain) runTrials(ctx context.Context, trials int, seed int64) (*Report, error) {
	file := slices.Clone(c.steps)
	defer c.use(file)
	for i := range trials {
		s := seed + int64(i)
		p := c.plan(file, s)
		c.use(p.order)
		names := make([]string, len(p.order))
		for j, st := range p.order {
			names[j] = st.Name
		}
		row := PhaseName(fmt.Sprintf("CHAIN_SEED_%d", s))
		if p.fault != "" {
			row = PhaseName(fmt.Sprintf("%s_%s_%d_%d", row, p.fault, p.k, p.k+1))
		}
		result := runTimedPhase(row, func() (PhaseStatus, string, string, string) {
			if p.fault == "" {
				return StatusSkip, "no fault can be injected in this order", "", ""
			}
			return c.runCase(ctx, row, p.fault, p.k)
		})
		detail := fmt.Sprintf("order %s: %s", strings.Join(names, ", "), result.Detail)
		if result.Status == StatusFail {
			detail += fmt.Sprintf(" (reproduce with --trials 1 --seed %d)", s)
		}
		result.Detail = strings.ReplaceAll(detail, "\n", " ")
		c.report.Phases = append(c.report.Phases, result)
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("verify: chain stopped in %s: %w", row, err)
		}
	}
	c.report.finalize()
	return c.report, nil
}
