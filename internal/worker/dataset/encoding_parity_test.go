package dataset_test

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/core/flowspec"
	"github.com/SignalGate/signalgate/internal/core/rule"
	"github.com/SignalGate/signalgate/internal/model"
	"github.com/SignalGate/signalgate/internal/worker/cube"
	"github.com/SignalGate/signalgate/internal/worker/dataset"
	"github.com/SignalGate/signalgate/internal/worker/eclat"
)

// Encoding parity: a value the miners read from ClickHouse is the string the
// server's engine compares for the same event. The farm sends one value per
// minable field, the humans three others; every value goes through the
// server's sink into ClickHouse and back out through the miners, and the
// mined rule must match a fresh farm member in the engine.

// parityValues lists, for some fields, the farm's value followed by the
// three human values, as the collector sends them (text form). Fields not
// listed get a default for their Go type (parityValuesFor). The humans'
// float values are what browsers report; each farm float value is one that
// ClickHouse prints differently from Go's %g, so the engine's text must be
// the column's (fields.FormatFloat32 and FormatFloat64): a Float32 column
// keeps about 7 significant digits (0.123456789 reads back as 0.12345679)
// and rounds 16777217 to 16777216, and ClickHouse writes numbers from 1e6
// up to 1e21 and down to 1e-6 without an exponent (1000000, 0.00002,
// 0.0000125 where %g writes 1e+06, 2e-05, 1.25e-05) and the others as 1.5e-7
// and 2.5e21 (%g: 1.5e-07, 2.5e+21).
var parityValues = map[string][4]string{
	"screen_width":                     {"412", "1920", "1440", "2560"},
	"screen_height":                    {"915", "1080", "900", "1440"},
	"hardware_concurrency":             {"2", "8", "12", "16"},
	"device_memory":                    {"0.123456789", "8", "4", "2"},
	"connection_downlink":              {"1e6", "10", "2.5", "0.35"},
	"gpu_aliased_point_size_range_max": {"16777217", "1024", "2047", "63"},
	"gpu_max_anisotropy":               {"2e-05", "16", "8", "4"},
	"gpu_renderer":                     {"ANGLE (Apple, ANGLE Metal Renderer: Apple M1, Unspecified Version)", "Mesa Intel(R) UHD Graphics 620", "llvmpipe", "WebKit WebGL"},
	"gpu_vendor":                       {"Google Inc. (Apple)", "Intel", "Mesa", "WebKit"},
	"timezone":                         {"America/Argentina/Buenos_Aires", "Europe/Lisbon", "Asia/Tokyo", "UTC"},
	"timezone_offset":                  {"-330", "0", "60", "-120"},
	"timezone_offset_jan":              {"-345", "0", "60", "-120"},
	"timezone_offset_jun":              {"-300", "60", "120", "-60"},
	"ua_data_brands":                   {`"Chromium";v="124", "Not-A.Brand";v="99"`, "Google Chrome 124", "Edge 123", "Opera 109"},
	"audio_oscillator_sum":             {"2.5e21", "35.73833402246237", "0", "124.0434806260746"},
	"audio_base_latency":               {"1.25e-05", "0.01", "0", "0.0029024943310657597"},
	"audio_sample_rate":                {"44100", "48000", "96000", "22050"},
	"battery_level":                    {"1.5e-7", "1", "0.83", "0.2"},
}

// parityFloatText is the text ClickHouse prints for each farm float value of
// parityValues: what the miners read and what the engine must compare.
var parityFloatText = map[string]string{
	"device_memory":                    "0.12345679",
	"connection_downlink":              "1000000",
	"gpu_aliased_point_size_range_max": "16777216",
	"gpu_max_anisotropy":               "0.00002",
	"battery_level":                    "1.5e-7",
	"audio_oscillator_sum":             "2.5e21",
	"audio_base_latency":               "0.0000125",
}

// parityValuesFor returns the farm value and the three human values of a
// field: the listed ones, or a default for the field's Go type. Strings
// carry a comma, quotes, HTML characters and non-ASCII, in mixed case.
func parityValuesFor(t *testing.T, field string) [4]string {
	t.Helper()
	if v, ok := parityValues[field]; ok {
		return v
	}
	var probe model.Event
	f, err := eventField(&probe, field)
	require.NoError(t, err)
	switch f.Type().String() {
	case "string":
		return [4]string{
			fmt.Sprintf(`Farm %s, "Ünïcode" <b>&amp;</b> Value`, field),
			"human-a-" + field, "Human-B-" + field, "HUMAN C " + field,
		}
	case "*int":
		return [4]string{"7", "1", "3", "5"}
	case "*float64":
		return [4]string{"1.5", "2.5", "3.25", "4.75"}
	case "*bool":
		return [4]string{"false", "true", "true", "true"}
	default:
		t.Fatalf("field %s: no parity values for type %s", field, f.Type())
		return [4]string{}
	}
}

// parityEvent returns an event with variant v (0 = farm, 1-3 = humans) of
// every field in fields.
func parityEvent(t *testing.T, tenant, user, method string, at time.Time, fields []string, v int) *model.Event {
	t.Helper()
	e := newEvent(tenant, user, method, at)
	for _, f := range fields {
		mustSet(t, e, f, parityValuesFor(t, f)[v])
	}
	return e
}

// insertParityFixture writes 20 farm signups and 30 humans (10 per human
// variant), each with a signup and a signup_verified.
func insertParityFixture(t *testing.T, db, tenant string, fields []string) {
	t.Helper()
	at := time.Now().Add(-10 * time.Minute)
	var events []*model.Event
	for i := 0; i < 20; i++ {
		events = append(events, parityEvent(t, tenant, fmt.Sprintf("farm-%02d", i), methodSignup, at, fields, 0))
	}
	for i := 0; i < 30; i++ {
		user := fmt.Sprintf("human-%02d", i)
		v := 1 + i%3
		events = append(events,
			parityEvent(t, tenant, user, methodSignup, at, fields, v),
			parityEvent(t, tenant, user, methodVerified, at.Add(time.Second), fields, v))
	}
	insertEvents(t, db, tenant, events)
}

// requireParity checks one mined rule against the engine: the rule blocks a
// fresh farm member and allows every human variant, and an event built from
// nothing but the rule's own values (the mined strings, parsed back into the
// Event's field types) matches it too.
func requireParity(t *testing.T, tenant string, rl rule.Rule, allFields []string) {
	t.Helper()
	rules := []rule.Rule{rl}
	farm := parityEvent(t, tenant, "fresh-farm", methodSignup, time.Now(), allFields, 0)
	assert.Equal(t, rule.ActionBlock, verdict(rules, tenant, farm), "rule %q must block a fresh farm member", rl.Description)
	for v := 1; v <= 3; v++ {
		human := parityEvent(t, tenant, "fresh-human", methodSignup, time.Now(), allFields, v)
		assert.Equal(t, rule.ActionAllow, verdict(rules, tenant, human), "rule %q must allow human variant %d", rl.Description, v)
	}

	fromMined := newEvent(tenant, "from-mined", methodSignup, time.Now())
	for f, p := range rl.Predicates {
		switch p.Operator {
		case rule.OpEqual:
			require.NoError(t, setField(fromMined, f, p.Value), "mined %s value %q must parse as the Event field", f, p.Value)
		case rule.OpIn:
			values, err := rule.ParseInValues(p.Value)
			require.NoError(t, err)
			require.NoError(t, setField(fromMined, f, values[0]))
		default:
			t.Fatalf("rule %q: unexpected operator %s on %s", rl.Description, p.Operator, f)
		}
	}
	assert.Equal(t, rule.ActionBlock, verdict(rules, tenant, fromMined),
		"an event carrying the mined values must match rule %q", rl.Description)
}

// TestEncodingParity_EveryMinableField: for every minable browser field,
// ECLAT mines the farm's value as an `equal` whose value is exactly the
// string the engine reads from the farm's event (FieldValue), and the rule
// matches a fresh farm member; CUBE, eight fields per flow (its bound), does
// the same with one eight-predicate rule per flow. The float fields carry
// values ClickHouse prints differently from Go's %g (parityFloatText) and
// pass like every other field.
func TestEncodingParity_EveryMinableField(t *testing.T) {
	db := freshDB(t)
	const tenant = "parity-fields"
	fields := minableBrowserFields()
	require.Len(t, fields, 53, "55 browser fields minus the two arrays")
	var floatFields []string
	for _, f := range fields {
		var probe model.Event
		if ef, err := eventField(&probe, f); err == nil && ef.Type().String() == "*float64" {
			floatFields = append(floatFields, f)
		}
	}
	require.Len(t, floatFields, len(parityFloatText), "every float field has a farm value that %%g renders differently")
	for _, f := range floatFields {
		text, ok := parityFloatText[f]
		require.True(t, ok, "float field %s has no expected ClickHouse text", f)
		farmValue, err := strconv.ParseFloat(parityValuesFor(t, f)[0], 64)
		require.NoError(t, err)
		require.NotEqual(t, fmt.Sprintf("%g", farmValue), text, "%s: the farm value must be one %%g renders differently", f)
	}
	insertParityFixture(t, db, tenant, fields)
	conn := openConn(t)
	farm := parityEvent(t, tenant, "probe", methodSignup, time.Now(), fields, 0)

	t.Run("eclat", func(t *testing.T) {
		spec := mineSpec(tenant, "parity-eclat", flowspec.StrategyEclat, fields)
		spec.MaxItemsetSize = 1
		res, err := eclat.New(dataset.NewClickHouseSource(conn, db, chEventsTable)).Run(t.Context(), spec)
		require.NoError(t, err)
		requireValidRules(t, res.Rules)

		byField := map[string]rule.Rule{}
		for _, rl := range res.Rules {
			require.Len(t, rl.Predicates, 1)
			for f := range rl.Predicates {
				byField[f] = rl
			}
		}
		for _, f := range fields {
			rl, ok := byField[f]
			if !assert.True(t, ok, "ECLAT mined no rule on %s", f) {
				continue
			}
			want, present := farm.FieldValue(f)
			require.True(t, present, f)
			assert.Equal(t, rule.Predicate{Operator: rule.OpEqual, Value: want}, rl.Predicates[f],
				"%s: the mined value must be the engine's string for the farm's value", f)
			if text, ok := parityFloatText[f]; ok {
				assert.Equal(t, text, rl.Predicates[f].Value, "%s: the mined value is ClickHouse's text", f)
			}
			requireParity(t, tenant, rl, fields)
		}
		assert.Len(t, res.Rules, len(fields), "one rule per field and none on the humans")
	})

	t.Run("cube", func(t *testing.T) {
		for start := 0; start < len(fields); start += 8 {
			chunk := fields[start:min(start+8, len(fields))]
			spec := mineSpec(tenant, fmt.Sprintf("parity-cube-%d", start), flowspec.StrategyCube, chunk)
			spec.MaxItemsetSize = len(chunk)
			res, err := cube.New(conn, db, chEventsTable).Run(t.Context(), spec)
			require.NoError(t, err)
			requireValidRules(t, res.Rules)
			if !assert.Len(t, res.Rules, 1, "fields %v: the farm's full grouping set only", chunk) {
				continue
			}
			rl := res.Rules[0]
			require.Len(t, rl.Predicates, len(chunk))
			for _, f := range chunk {
				want, _ := farm.FieldValue(f)
				assert.Equal(t, rule.Predicate{Operator: rule.OpEqual, Value: want}, rl.Predicates[f], f)
			}
			requireParity(t, tenant, rl, fields)
		}
	})
}

// The `in` fixture: four farm renderers (with commas, quotes, a backslash,
// HTML characters and non-ASCII) that sort before the four human ones, and
// four farm screen widths that sort before the human ones numerically but
// not lexically. A fifth group of humans has neither field (both missing).
var (
	inFarmRenderers = []string{
		`ANGLE (AMD, Radeon™ Pro 560X, "OpenGL" 4.1)`,
		"ANGLE (Apple, ANGLE Metal Renderer: Apple M1, Unspecified Version)",
		`ANGLE (Intel, Iris <Pro> & "Plus", naïve)`,
		`ANGLE (NVIDIA, GeForce \ RTX 3060)`,
	}
	inHumanRenderers = []string{"Intel Iris OpenGL Engine", "Mesa DRI Intel(R) HD Graphics", "WebKit WebGL", "llvmpipe"}
	inFarmWidths     = []string{"320", "360", "375", "412"}
	inHumanWidths    = []string{"1280", "1440", "2560", "3840"}
)

func insertInFixture(t *testing.T, db, tenant string) {
	t.Helper()
	at := time.Now().Add(-10 * time.Minute)
	var events []*model.Event
	for i := 0; i < 40; i++ {
		e := newEvent(tenant, fmt.Sprintf("farm-%02d", i), methodSignup, at)
		mustSet(t, e, "gpu_renderer", inFarmRenderers[i%4])
		mustSet(t, e, "screen_width", inFarmWidths[i%4])
		events = append(events, e)
	}
	for i := 0; i < 20; i++ {
		for _, m := range []string{methodSignup, methodVerified} {
			e := newEvent(tenant, fmt.Sprintf("human-%02d", i), m, at)
			mustSet(t, e, "gpu_renderer", inHumanRenderers[i%4])
			mustSet(t, e, "screen_width", inHumanWidths[i%4])
			events = append(events, e)
		}
	}
	for i := 0; i < 10; i++ {
		for _, m := range []string{methodSignup, methodVerified} {
			events = append(events, newEvent(tenant, fmt.Sprintf("bare-%02d", i), m, at))
		}
	}
	insertEvents(t, db, tenant, events)
}

// TestEncodingParity_InValues: with two buckets per field, ECLAT puts the
// four farm values of each field into one `in` bucket. The renderer bucket
// is a compact JSON array that keeps every comma, quote, backslash, HTML
// character and non-ASCII letter of its values; the width bucket is cut in
// numeric order although a fifth of the rows have no width (the missing
// bucket stays out of numeric detection and of the equi-frequency cut, which
// would otherwise sort "1280" before "320"). Each farm value is blocked by
// the engine, each human value allowed, and two runs give byte-identical
// predicates.
func TestEncodingParity_InValues(t *testing.T) {
	db := freshDB(t)
	const tenant = "parity-in"
	insertInFixture(t, db, tenant)
	conn := openConn(t)
	fields := []string{"gpu_renderer", "screen_width"}

	mine := func(t *testing.T) []rule.Rule {
		spec := mineSpec(tenant, "parity-in", flowspec.StrategyEclat, fields)
		spec.MaxItemsetSize = 1
		spec.MaxDivisionsPerField = 2
		res, err := eclat.New(dataset.NewClickHouseSource(conn, db, chEventsTable)).Run(t.Context(), spec)
		require.NoError(t, err)
		requireValidRules(t, res.Rules)
		return res.Rules
	}
	rules := mine(t)
	require.Len(t, rules, 2, "one farm bucket per field: %v", rules)

	wantRenderers, err := rule.FormatInValues(inFarmRenderers)
	require.NoError(t, err)
	assert.Equal(t,
		`["ANGLE (AMD, Radeon™ Pro 560X, \"OpenGL\" 4.1)","ANGLE (Apple, ANGLE Metal Renderer: Apple M1, Unspecified Version)","ANGLE (Intel, Iris <Pro> & \"Plus\", naïve)","ANGLE (NVIDIA, GeForce \\ RTX 3060)"]`,
		wantRenderers, "compact JSON, HTML characters and non-ASCII unescaped, lex order")
	wantWidths := `["320","360","375","412"]`

	for _, rl := range rules {
		require.Len(t, rl.Predicates, 1)
		if p, ok := rl.Predicates["gpu_renderer"]; ok {
			assert.Equal(t, rule.Predicate{Operator: rule.OpIn, Value: wantRenderers}, p)
		} else {
			assert.Equal(t, rule.Predicate{Operator: rule.OpIn, Value: wantWidths}, rl.Predicates["screen_width"],
				"the width bucket is cut in numeric order")
		}
	}

	for _, rl := range rules {
		for f, p := range rl.Predicates {
			values, err := rule.ParseInValues(p.Value)
			require.NoError(t, err)
			farmValues, humanValues := inFarmRenderers, inHumanRenderers
			if f == "screen_width" {
				farmValues, humanValues = inFarmWidths, inHumanWidths
			}
			assert.Equal(t, farmValues, values, "%s: the in value lists the farm bucket in its order", f)
			for _, v := range farmValues {
				e := newEvent(tenant, "fresh-farm", methodSignup, time.Now())
				mustSet(t, e, f, v)
				assert.Equal(t, rule.ActionBlock, verdict([]rule.Rule{rl}, tenant, e), "%s %q must be blocked", f, v)
				if f == "gpu_renderer" {
					mustSet(t, e, f, strings.ToUpper(v))
					assert.Equal(t, rule.ActionBlock, verdict([]rule.Rule{rl}, tenant, e), "in ignores case: %q", v)
				}
			}
			for _, v := range humanValues {
				e := newEvent(tenant, "fresh-human", methodSignup, time.Now())
				mustSet(t, e, f, v)
				assert.Equal(t, rule.ActionAllow, verdict([]rule.Rule{rl}, tenant, e), "%s %q must be allowed", f, v)
			}
			if f == "gpu_renderer" {
				for _, fragment := range strings.Split(inFarmRenderers[1], ",") {
					e := newEvent(tenant, "fragment", methodSignup, time.Now())
					mustSet(t, e, f, strings.TrimSpace(fragment))
					assert.Equal(t, rule.ActionAllow, verdict([]rule.Rule{rl}, tenant, e),
						"a comma fragment %q is not a value of the bucket", fragment)
				}
			}
		}
	}

	// The UPSERT identity is stable: a second run over the same rows gives
	// byte-identical predicates.
	again := mine(t)
	assert.Equal(t, predicateJSON(t, rules), predicateJSON(t, again))
}

// predicateJSON returns the stored form of each rule's predicates, sorted.
func predicateJSON(t *testing.T, rules []rule.Rule) []string {
	t.Helper()
	out := make([]string, 0, len(rules))
	for _, rl := range rules {
		b, err := json.Marshal(rl.Predicates)
		require.NoError(t, err)
		out = append(out, string(b))
	}
	slices.Sort(out)
	return out
}
