package demo

import "encoding/json"

// FlowName is the name of the demo's flow.
const FlowName = "demo-signup"

// The demo flow's settings. CUBE with action block is a demo-only choice:
// a real flow starts in shadow mode (dry_run_block) and goes live after a
// preview. The schedule is the shortest a flow may have, and the budget
// leaves the 20 seconds a run needs to save and publish its rules before
// the next tick. The 300 bots are about a tenth of the method's events, well
// under max_blocked_fraction.
const (
	flowStrategy            = "cube"
	flowSchedule            = "1m"
	flowWallClockBudget     = "30s"
	flowConversionThreshold = 0.05
	flowMinNumElInGroup     = 50
	flowAnalysisWindow      = "1h"
	flowMaxBlockedFraction  = 0.5
	flowAction              = "block"
)

// flowBody is the create body of the demo flow, flat: the spec fields
// beside the name. Every field it leaves out takes its default
// (rule_lifespan 1h, priority 20, max_itemset_size 7, ...).
type flowBody struct {
	Name                string   `json:"name"`
	Method              string   `json:"method"`
	TargetMethod        string   `json:"target_method"`
	Strategy            string   `json:"strategy"`
	Schedule            string   `json:"schedule"`
	WallClockBudget     string   `json:"wall_clock_budget"`
	IncludedFields      []string `json:"included_fields"`
	ConversionThreshold float64  `json:"conversion_threshold"`
	MinNumElInGroup     int      `json:"min_num_el_in_group"`
	AnalysisWindow      string   `json:"analysis_window"`
	MaxBlockedFraction  float64  `json:"max_blocked_fraction"`
	Action              string   `json:"action"`
}

// FlowBody returns the JSON create body of the demo flow, the body the demo
// POSTs to /admin/v1/tenants/<tenant>/flows.
func FlowBody() json.RawMessage {
	raw, err := json.Marshal(flowBody{
		Name:                FlowName,
		Method:              Method,
		TargetMethod:        TargetMethod,
		Strategy:            flowStrategy,
		Schedule:            flowSchedule,
		WallClockBudget:     flowWallClockBudget,
		IncludedFields:      IncludedFields,
		ConversionThreshold: flowConversionThreshold,
		MinNumElInGroup:     flowMinNumElInGroup,
		AnalysisWindow:      flowAnalysisWindow,
		MaxBlockedFraction:  flowMaxBlockedFraction,
		Action:              flowAction,
	})
	if err != nil {
		panic(err) // a struct of strings and numbers always marshals
	}
	return raw
}
