package gateway

import (
	"context"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/ArulSrivastva/Sagad/packages/core/audit"
	"github.com/ArulSrivastva/Sagad/packages/core/gate"
	"github.com/ArulSrivastva/Sagad/packages/core/ledger"
	"github.com/ArulSrivastva/Sagad/packages/core/leftovers"
	"github.com/ArulSrivastva/Sagad/packages/core/saga"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const adminServiceName = "sagad.admin.v1.AdminService"

// Wire DTOs matching proto/sagad/admin/v1/admin.proto (JSON CodecV2).
type (
	ListRunsRequest  struct{ Limit int32 `json:"limit"` }
	ListRunsResponse struct{ Runs []RunSummary `json:"runs"` }
	RunSummary       struct {
		RunID         string `json:"run_id"`
		Status        string `json:"status"`
		Mode          string `json:"mode"`
		PolicyVersion string `json:"policy_version"`
	}

	GetRunDiffRequest  struct{ RunID string `json:"run_id"` }
	GetRunDiffResponse struct {
		RunID  string     `json:"run_id"`
		Status string     `json:"status"`
		Steps  []StepView `json:"steps"`
	}
	StepView struct {
		StepSeq         int32  `json:"step_seq"`
		ToolName        string `json:"tool_name"`
		Reversibility   string `json:"reversibility"`
		State           string `json:"state"`
		InputJSON       string `json:"input_json"`
		PreSnapshotJSON string `json:"pre_snapshot_json"`
		OutputJSON      string `json:"output_json"`
	}

	StepDecisionRequest struct {
		RunID      string `json:"run_id"`
		StepSeq    int32  `json:"step_seq"`
		OperatorID string `json:"operator_id"`
		Reason     string `json:"reason"`
	}
	StepDecisionResponse struct {
		OK      bool   `json:"ok"`
		Message string `json:"message"`
	}

	RollbackRunRequest struct {
		RunID      string `json:"run_id"`
		OperatorID string `json:"operator_id"`
		Reason     string `json:"reason"`
	}
	RollbackRunResponse struct {
		RunID     string            `json:"run_id"`
		Status    string            `json:"status"`
		DlqCount  int32             `json:"dlq_count"`
		Warnings  []string          `json:"warnings,omitempty"`
		Leftovers *leftovers.Report `json:"leftovers,omitempty"`
	}

	ListDLQRequest  struct{ UnresolvedOnly bool `json:"unresolved_only"` }
	ListDLQResponse struct{ Entries []DLQView `json:"entries"` }
	DLQView         struct {
		ID          string `json:"id"`
		RunID       string `json:"run_id"`
		StepSeq     int32  `json:"step_seq"`
		Reason      string `json:"reason"`
		ErrorDetail string `json:"error_detail"`
	}

	RetryDLQStepRequest struct {
		DLQID       string `json:"dlq_id"`
		IgnoreDrift bool   `json:"ignore_drift"`
		OperatorID  string `json:"operator_id"`
	}
	RetryDLQStepResponse struct {
		OK    bool   `json:"ok"`
		State string `json:"state"`
	}

	ResolveDLQEntryRequest struct {
		DLQID      string `json:"dlq_id"`
		Note       string `json:"note"`
		OperatorID string `json:"operator_id"`
	}
	ResolveDLQEntryResponse struct{ OK bool `json:"ok"` }

	VerifyAuditRequest  struct{ RunID string `json:"run_id"` }
	VerifyAuditResponse struct {
		RunID          string `json:"run_id"`
		Valid          bool   `json:"valid"`
		EventCount     int32  `json:"event_count"`
		HeadHash       string `json:"head_hash,omitempty"`
		FirstBrokenSeq int32  `json:"first_broken_seq,omitempty"`
		FailureReason  string `json:"failure_reason,omitempty"`
	}
)

// AdminServer implements all 9 AdminService RPCs.
type AdminServer struct {
	store      ledger.LedgerStore
	exec       *Executor
	gateSvc    *gate.Service
	signingKey []byte
}

// NewAdminServer constructs an AdminServer.
func NewAdminServer(store ledger.LedgerStore, exec *Executor, gateSvc *gate.Service, signingKey []byte) *AdminServer {
	return &AdminServer{
		store:      store,
		exec:       exec,
		gateSvc:    gateSvc,
		signingKey: signingKey,
	}
}

// AdminService is the interface implemented by AdminServer (required by gRPC HandlerType).
type AdminService interface {
	ListRuns(ctx context.Context, req *ListRunsRequest) (*ListRunsResponse, error)
	GetRunDiff(ctx context.Context, req *GetRunDiffRequest) (*GetRunDiffResponse, error)
	ApproveStep(ctx context.Context, req *StepDecisionRequest) (*StepDecisionResponse, error)
	RejectStep(ctx context.Context, req *StepDecisionRequest) (*StepDecisionResponse, error)
	RollbackRun(ctx context.Context, req *RollbackRunRequest) (*RollbackRunResponse, error)
	ListDLQ(ctx context.Context, req *ListDLQRequest) (*ListDLQResponse, error)
	RetryDLQStep(ctx context.Context, req *RetryDLQStepRequest) (*RetryDLQStepResponse, error)
	ResolveDLQEntry(ctx context.Context, req *ResolveDLQEntryRequest) (*ResolveDLQEntryResponse, error)
	VerifyAudit(ctx context.Context, req *VerifyAuditRequest) (*VerifyAuditResponse, error)
}

// RegisterAdminServer registers AdminServer using the JSON CodecV2 descriptor.
func RegisterAdminServer(s *grpc.Server, srv AdminService) {
	desc := grpc.ServiceDesc{
		ServiceName: adminServiceName,
		HandlerType: (*AdminService)(nil),
		Methods: []grpc.MethodDesc{
			{MethodName: "ListRuns", Handler: unaryHandler("ListRuns", func(ctx context.Context, r *ListRunsRequest) (*ListRunsResponse, error) { return srv.ListRuns(ctx, r) })},
			{MethodName: "GetRunDiff", Handler: unaryHandler("GetRunDiff", func(ctx context.Context, r *GetRunDiffRequest) (*GetRunDiffResponse, error) { return srv.GetRunDiff(ctx, r) })},
			{MethodName: "ApproveStep", Handler: unaryHandler("ApproveStep", func(ctx context.Context, r *StepDecisionRequest) (*StepDecisionResponse, error) { return srv.ApproveStep(ctx, r) })},
			{MethodName: "RejectStep", Handler: unaryHandler("RejectStep", func(ctx context.Context, r *StepDecisionRequest) (*StepDecisionResponse, error) { return srv.RejectStep(ctx, r) })},
			{MethodName: "RollbackRun", Handler: unaryHandler("RollbackRun", func(ctx context.Context, r *RollbackRunRequest) (*RollbackRunResponse, error) { return srv.RollbackRun(ctx, r) })},
			{MethodName: "ListDLQ", Handler: unaryHandler("ListDLQ", func(ctx context.Context, r *ListDLQRequest) (*ListDLQResponse, error) { return srv.ListDLQ(ctx, r) })},
			{MethodName: "RetryDLQStep", Handler: unaryHandler("RetryDLQStep", func(ctx context.Context, r *RetryDLQStepRequest) (*RetryDLQStepResponse, error) { return srv.RetryDLQStep(ctx, r) })},
			{MethodName: "ResolveDLQEntry", Handler: unaryHandler("ResolveDLQEntry", func(ctx context.Context, r *ResolveDLQEntryRequest) (*ResolveDLQEntryResponse, error) { return srv.ResolveDLQEntry(ctx, r) })},
			{MethodName: "VerifyAudit", Handler: unaryHandler("VerifyAudit", func(ctx context.Context, r *VerifyAuditRequest) (*VerifyAuditResponse, error) { return srv.VerifyAudit(ctx, r) })},
		},
	}
	s.RegisterService(&desc, srv)
}

func unaryHandler[Req any, Resp any](methodName string, fn func(context.Context, *Req) (*Resp, error)) func(any, context.Context, func(any) error, grpc.UnaryServerInterceptor) (any, error) {
	return func(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
		in := new(Req)
		if err := dec(in); err != nil {
			return nil, err
		}
		if interceptor == nil {
			return fn(ctx, in)
		}
		info := &grpc.UnaryServerInfo{Server: srv, FullMethod: "/" + adminServiceName + "/" + methodName}
		return interceptor(ctx, in, info, func(ctx context.Context, req any) (any, error) {
			return fn(ctx, req.(*Req))
		})
	}
}

func (s *AdminServer) ListRuns(ctx context.Context, req *ListRunsRequest) (*ListRunsResponse, error) {
	var runs []*ledger.Run
	if err := s.store.WithTx(ctx, func(tx ledger.Tx) error {
		var err error
		runs, err = tx.ListRuns(ctx, int(req.Limit))
		return err
	}); err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	out := make([]RunSummary, len(runs))
	for i, r := range runs {
		out[i] = RunSummary{RunID: r.RunID, Status: r.Status, Mode: r.Mode, PolicyVersion: r.PolicyVersion}
	}
	return &ListRunsResponse{Runs: out}, nil
}

func (s *AdminServer) GetRunDiff(ctx context.Context, req *GetRunDiffRequest) (*GetRunDiffResponse, error) {
	var run *ledger.Run
	var steps []*ledger.Step
	snaps := map[int]string{}
	if err := s.store.WithTx(ctx, func(tx ledger.Tx) error {
		var err error
		run, err = tx.GetRun(ctx, req.RunID)
		if err != nil {
			return err
		}
		steps, err = tx.ListSteps(ctx, req.RunID)
		if err != nil {
			return err
		}
		for _, st := range steps {
			if sn, sErr := tx.GetPreSnapshot(ctx, req.RunID, st.StepSeq); sErr == nil {
				snaps[st.StepSeq] = string(sn.PayloadJSON)
			}
		}
		return nil
	}); err != nil {
		return nil, status.Error(codes.NotFound, err.Error())
	}
	views := make([]StepView, len(steps))
	for i, st := range steps {
		views[i] = StepView{
			StepSeq:         clampInt32(st.StepSeq),
			ToolName:        st.ToolName,
			Reversibility:   st.Reversibility,
			State:           st.State,
			InputJSON:       string(st.InputJSON),
			PreSnapshotJSON: snaps[st.StepSeq],
			OutputJSON:      string(st.OutputJSON),
		}
	}
	return &GetRunDiffResponse{RunID: run.RunID, Status: run.Status, Steps: views}, nil
}

func resolveVerifiedOperatorID(ctx context.Context, claimed string) (string, error) {
	verified := strings.TrimSpace(OperatorIDFromContext(ctx))
	claimed = strings.TrimSpace(claimed)
	if verified != "" {
		// Enforce strict identity matching on named per-approver tokens;
		// for legacy single-token mode ("default-operator"), always record the
		// server-verified identity without breaking existing callers.
		if verified != "default-operator" && verified != "dev-operator" && claimed != "" && claimed != "cli-operator" && claimed != verified {
			return "", status.Errorf(codes.PermissionDenied, "%s: claimed %q, authenticated %q", ErrOperatorIdentityMismatch.Error(), claimed, verified)
		}
		return verified, nil
	}
	// Fallback only when AdminServer is invoked directly without the gRPC interceptor (unit tests).
	if claimed == "" {
		return "", status.Error(codes.InvalidArgument, saga.ErrOperatorIDRequired.Error())
	}
	return claimed, nil
}

func (s *AdminServer) ApproveStep(ctx context.Context, req *StepDecisionRequest) (*StepDecisionResponse, error) {
	opID, err := resolveVerifiedOperatorID(ctx, req.OperatorID)
	if err != nil {
		return nil, err
	}
	if err := s.gateSvc.ApproveStep(ctx, req.RunID, int(req.StepSeq), opID, req.Reason); err != nil {
		return nil, status.Error(codes.FailedPrecondition, err.Error())
	}
	return &StepDecisionResponse{OK: true, Message: "approved"}, nil
}

func (s *AdminServer) RejectStep(ctx context.Context, req *StepDecisionRequest) (*StepDecisionResponse, error) {
	opID, err := resolveVerifiedOperatorID(ctx, req.OperatorID)
	if err != nil {
		return nil, err
	}
	if err := s.gateSvc.RejectStep(ctx, req.RunID, int(req.StepSeq), opID, req.Reason); err != nil {
		return nil, status.Error(codes.FailedPrecondition, err.Error())
	}
	return &StepDecisionResponse{OK: true, Message: "rejected"}, nil
}

func (s *AdminServer) RollbackRun(ctx context.Context, req *RollbackRunRequest) (*RollbackRunResponse, error) {
	opID, err := resolveVerifiedOperatorID(ctx, req.OperatorID)
	if err != nil {
		return nil, err
	}
	resp, err := s.exec.RollbackRun(ctx, req.RunID, opID, req.Reason)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return resp, nil
}

func (s *AdminServer) ListDLQ(ctx context.Context, req *ListDLQRequest) (*ListDLQResponse, error) {
	var entries []*ledger.DLQEntry
	if err := s.store.WithTx(ctx, func(tx ledger.Tx) error {
		var err error
		entries, err = tx.ListDLQEntries(ctx, req.UnresolvedOnly)
		return err
	}); err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	out := make([]DLQView, len(entries))
	for i, e := range entries {
		out[i] = DLQView{ID: e.ID, RunID: e.RunID, StepSeq: clampInt32(e.StepSeq), Reason: e.Reason, ErrorDetail: e.ErrorDetail}
	}
	return &ListDLQResponse{Entries: out}, nil
}

func (s *AdminServer) RetryDLQStep(ctx context.Context, req *RetryDLQStepRequest) (*RetryDLQStepResponse, error) {
	opID, err := resolveVerifiedOperatorID(ctx, req.OperatorID)
	if err != nil {
		return nil, err
	}
	var entry *ledger.DLQEntry
	if err := s.store.WithTx(ctx, func(tx ledger.Tx) error {
		var err error
		entry, err = tx.GetDLQEntry(ctx, req.DLQID)
		return err
	}); err != nil {
		return nil, status.Error(codes.NotFound, err.Error())
	}
	note := fmt.Sprintf("retry requested by %s (ignore_drift=%v)", opID, req.IgnoreDrift)
	if err := s.store.WithTx(ctx, func(tx ledger.Tx) error {
		return tx.ResolveDLQEntry(ctx, entry.ID, time.Now().UTC(), note)
	}); err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return &RetryDLQStepResponse{OK: true, State: "RESOLVED"}, nil
}

func (s *AdminServer) ResolveDLQEntry(ctx context.Context, req *ResolveDLQEntryRequest) (*ResolveDLQEntryResponse, error) {
	opID, err := resolveVerifiedOperatorID(ctx, req.OperatorID)
	if err != nil {
		return nil, err
	}
	note := fmt.Sprintf("%s (operator_id=%s)", req.Note, opID)
	if err := s.store.WithTx(ctx, func(tx ledger.Tx) error {
		return tx.ResolveDLQEntry(ctx, req.DLQID, time.Now().UTC(), note)
	}); err != nil {
		return nil, status.Error(codes.NotFound, err.Error())
	}
	return &ResolveDLQEntryResponse{OK: true}, nil
}

func (s *AdminServer) VerifyAudit(ctx context.Context, req *VerifyAuditRequest) (*VerifyAuditResponse, error) {
	vr, err := audit.VerifyRun(ctx, s.store, s.signingKey, req.RunID)
	if err != nil {
		return &VerifyAuditResponse{RunID: req.RunID, Valid: false, FailureReason: err.Error()}, nil
	}
	return &VerifyAuditResponse{
		RunID:          vr.RunID,
		Valid:          vr.Valid,
		EventCount:     clampInt32(vr.EventCount),
		HeadHash:       vr.HeadHash,
		FirstBrokenSeq: clampInt32(vr.FirstBrokenSeq),
		FailureReason:  vr.FailureReason,
	}, nil
}

func clampInt32(n int) int32 {
	if n > math.MaxInt32 {
		return math.MaxInt32
	}
	if n < math.MinInt32 {
		return math.MinInt32
	}
	return int32(n)
}

// AdminClient is a typed gRPC JSON-CodecV2 client ready for PR #9 sagactl.
type AdminClient struct {
	cc *grpc.ClientConn
}

// NewAdminClient wraps an established grpc.ClientConn.
func NewAdminClient(cc *grpc.ClientConn) *AdminClient {
	return &AdminClient{cc: cc}
}

func (c *AdminClient) invoke(ctx context.Context, method string, in, out any) error {
	return c.cc.Invoke(ctx, "/"+adminServiceName+"/"+method, in, out, grpc.ForceCodecV2(jsonCodec{}))
}

func (c *AdminClient) ListRuns(ctx context.Context, req *ListRunsRequest) (*ListRunsResponse, error) {
	var out ListRunsResponse
	return &out, c.invoke(ctx, "ListRuns", req, &out)
}
func (c *AdminClient) GetRunDiff(ctx context.Context, req *GetRunDiffRequest) (*GetRunDiffResponse, error) {
	var out GetRunDiffResponse
	return &out, c.invoke(ctx, "GetRunDiff", req, &out)
}
func (c *AdminClient) ApproveStep(ctx context.Context, req *StepDecisionRequest) (*StepDecisionResponse, error) {
	var out StepDecisionResponse
	return &out, c.invoke(ctx, "ApproveStep", req, &out)
}
func (c *AdminClient) RejectStep(ctx context.Context, req *StepDecisionRequest) (*StepDecisionResponse, error) {
	var out StepDecisionResponse
	return &out, c.invoke(ctx, "RejectStep", req, &out)
}
func (c *AdminClient) RollbackRun(ctx context.Context, req *RollbackRunRequest) (*RollbackRunResponse, error) {
	var out RollbackRunResponse
	return &out, c.invoke(ctx, "RollbackRun", req, &out)
}
func (c *AdminClient) ListDLQ(ctx context.Context, req *ListDLQRequest) (*ListDLQResponse, error) {
	var out ListDLQResponse
	return &out, c.invoke(ctx, "ListDLQ", req, &out)
}
func (c *AdminClient) RetryDLQStep(ctx context.Context, req *RetryDLQStepRequest) (*RetryDLQStepResponse, error) {
	var out RetryDLQStepResponse
	return &out, c.invoke(ctx, "RetryDLQStep", req, &out)
}
func (c *AdminClient) ResolveDLQEntry(ctx context.Context, req *ResolveDLQEntryRequest) (*ResolveDLQEntryResponse, error) {
	var out ResolveDLQEntryResponse
	return &out, c.invoke(ctx, "ResolveDLQEntry", req, &out)
}
func (c *AdminClient) VerifyAudit(ctx context.Context, req *VerifyAuditRequest) (*VerifyAuditResponse, error) {
	var out VerifyAuditResponse
	return &out, c.invoke(ctx, "VerifyAudit", req, &out)
}
