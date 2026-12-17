package rulesync

import (
	"context"
	"log/slog"

	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/obs"
)

// handleInvalidation is the subscriber side of the rule_invalidation channel.
// The grammar is rule.ParseInvalidation's (testdata in internal/core/rule):
//   - exactly "*" reloads every partition;
//   - "tenant:method" reloads that one partition (everything after the first
//     colon is the method, so "*:" is a partial reload of a tenant named "*");
//   - anything else is dropped without a reload.
//
// Each reload is counted in rulesync_reloads_total under the trigger
// invalidation_full or invalidation_partial.
func (s *Syncer) handleInvalidation(ctx context.Context, msg string) {
	switch kind, tenantID, method := rule.ParseInvalidation(msg); kind {
	case rule.InvalidationFullReload:
		if err := s.fullReload(ctx); err != nil {
			slog.Error("full rule reload from an invalidation failed", slog.String("err", err.Error()))
			obs.M.RulesyncReloads.Add(1, TriggerInvalidationFull, OutcomeError)
		} else {
			obs.M.RulesyncReloads.Add(1, TriggerInvalidationFull, OutcomeOK)
		}
	case rule.InvalidationPartial:
		if err := s.partialReload(ctx, tenantID, method); err != nil {
			slog.Error("partial rule reload from an invalidation failed",
				slog.String("partition", rule.PartitionKey(tenantID, method)), slog.String("err", err.Error()))
			obs.M.RulesyncReloads.Add(1, TriggerInvalidationPartial, OutcomeError)
		} else {
			obs.M.RulesyncReloads.Add(1, TriggerInvalidationPartial, OutcomeOK)
		}
	default:
		// rule.InvalidationIgnored: dropped.
	}
}
