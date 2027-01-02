package main

import (
	"context"
	"errors"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/verify"
)

// runTrace writes runs to the --trace-out file. A nil runTrace, which is what
// openTrace returns without the flag, runs them without writing anything.
type runTrace struct{ w *verify.TraceWriter }

func openTrace(path string) (*runTrace, error) {
	if path == "" {
		return nil, nil
	}
	w, err := verify.CreateTrace(path)
	if err != nil {
		return nil, err
	}
	return &runTrace{w: w}, nil
}

func (t *runTrace) close() {
	if t != nil {
		_ = t.w.Close()
	}
}

func (t *runTrace) verify(ctx context.Context, opts verify.Options) (*verify.Report, error) {
	start := time.Now()
	report, err := verify.Run(ctx, opts)
	if t == nil {
		return report, err
	}
	if err != nil {
		return nil, errors.Join(err, t.w.WriteError("sagactl.verify", start, err))
	}
	return report, t.w.WriteReport(report)
}

func (t *runTrace) score(ctx context.Context, opts verify.ScoreOptions) (*verify.ScoreReport, error) {
	start := time.Now()
	report, err := verify.RunScore(ctx, opts)
	if t == nil {
		return report, err
	}
	if err != nil {
		return nil, errors.Join(err, t.w.WriteError("sagactl.score", start, err))
	}
	return report, t.w.WriteScore(report)
}

// suite writes one trace per target that produced a report, and an error span
// for each that did not.
func (t *runTrace) suite(sr *verify.SuiteReport) error {
	if t == nil {
		return nil
	}
	for _, e := range sr.Entries {
		var err error
		if e.Report != nil {
			err = t.w.WriteReport(e.Report)
		} else {
			err = t.w.WriteError("sagactl.verify", time.Now(), errors.New(e.Name+": "+e.Error))
		}
		if err != nil {
			return err
		}
	}
	return nil
}
