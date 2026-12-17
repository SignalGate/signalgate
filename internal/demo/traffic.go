package demo

import (
	"fmt"
	"maps"
	"math/rand/v2"
)

// The methods of the demo traffic: every human and every bot sends Method;
// a human who goes on to verify the account also sends TargetMethod with the
// same fingerprint. The demo flow mines Method against TargetMethod.
const (
	Method       = "demo.signup"
	TargetMethod = "demo.signup_verified"
)

// Seed is the fixed seed of the demo traffic: every run sends the same
// requests and fingerprints. Only the envelopes differ from run to run (the
// sealer draws their nonces and keys from crypto/rand).
const Seed uint64 = 1

// The shape of the demo traffic.
const (
	// Humans is the number of humans; each sends Method once.
	Humans = 2000
	// ConversionRate is the share of humans who also send TargetMethod
	// (each human draws it from the seed, so the count is about 600).
	ConversionRate = 0.3
	// Farms is the number of device farms and BotsPerFarm the bots of
	// each; a bot sends Method once and never converts.
	Farms       = 3
	BotsPerFarm = 100
)

// IncludedFields are the fields the demo flow mines. The humans draw each
// of them from a distribution of common values; each farm holds two of them
// at values no human has.
var IncludedFields = []string{"gpu_renderer", "hardware_concurrency", "device_memory", "user_agent_platform", "timezone"}

// Event is one request of the demo traffic.
type Event struct {
	UserID string `json:"user_id"`
	IP     string `json:"ip"`
	Method string `json:"method"`
	// FP is the fingerprint the envelope carries: field-table names to
	// values of their type (string, int, float64 or bool).
	FP map[string]any `json:"fp"`
	// Farm is the device farm of a bot (1 to Farms) and 0 for a human. It
	// is the generator's ground truth and is never sent.
	Farm int `json:"farm,omitempty"`
}

// Bot reports whether the event comes from a device farm.
func (e Event) Bot() bool { return e.Farm != 0 }

// Traffic is the demo traffic of one seed.
type Traffic struct {
	// Events are the requests to POST to /v1/log, in send order.
	Events []Event
	// Humans, Converted and Bots count the humans, the humans who sent
	// TargetMethod too, and the bots.
	Humans, Converted, Bots int
	// FreshHuman is a new user with the most common value of every field:
	// the demo expects /v1/check to allow it. FreshBot is a new member of
	// farm 1: the demo expects /v1/check to block it.
	FreshHuman, FreshBot Event
}

// choice is one outcome of a trait with its weight: the values it gives
// one or more fields.
type choice struct {
	weight int
	values map[string]any
}

// trait is one draw of the human distribution: one field, or a few fields
// that go together (a screen's width and height).
type trait struct {
	name    string
	choices []choice
}

// one is a trait of a single field: weight, value, weight, value, ...
func one(field string, weightsAndValues ...any) trait {
	t := trait{name: field}
	for i := 0; i+1 < len(weightsAndValues); i += 2 {
		t.choices = append(t.choices, choice{weight: weightsAndValues[i].(int), values: map[string]any{field: weightsAndValues[i+1]}})
	}
	return t
}

// humanTraits is the human distribution: the five fields the flow mines,
// then fields it does not mine, which make the fingerprint look real. Each
// trait is drawn independently. The first choice of each mined field has
// the largest weight: the fresh human takes it.
var humanTraits = []trait{
	one("gpu_renderer",
		30, "ANGLE (Intel, Intel(R) UHD Graphics 620 Direct3D11 vs_5_0 ps_5_0, D3D11)",
		20, "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)",
		15, "ANGLE (AMD, AMD Radeon RX 6600 Direct3D11 vs_5_0 ps_5_0, D3D11)",
		20, "Apple GPU",
		15, "Adreno (TM) 650"),
	one("hardware_concurrency", 40, 8, 20, 4, 15, 12, 25, 16),
	one("device_memory", 60, 8.0, 30, 4.0, 10, 2.0),
	one("user_agent_platform", 50, "Win32", 25, "MacIntel", 15, "Linux armv81", 10, "iPhone"),
	one("timezone", 30, "America/New_York", 25, "Europe/Berlin", 15, "Asia/Tokyo", 15, "America/Sao_Paulo", 15, "Asia/Kolkata"),
	{name: "screen", choices: []choice{
		{45, map[string]any{"screen_width": 1920, "screen_height": 1080, "screen_avail_height": 1040}},
		{20, map[string]any{"screen_width": 1536, "screen_height": 864, "screen_avail_height": 824}},
		{20, map[string]any{"screen_width": 1440, "screen_height": 900, "screen_avail_height": 875}},
		{15, map[string]any{"screen_width": 390, "screen_height": 844, "screen_avail_height": 844}},
	}},
	one("color_depth", 85, 24, 15, 30),
	one("main_language", 35, "en-US", 25, "de-DE", 15, "ja-JP", 15, "pt-BR", 10, "hi-IN"),
	one("max_touch_points", 70, 0, 30, 5),
	one("cookie_enabled", 97, true, 3, false),
}

// farmValues are the values each farm holds constant: two mined fields
// each, at values no human draws (a software renderer, a headless server's
// platform, core count and time zone). A farm draws every other field from
// the human distribution, so a cube cell holds a farm's bots and no human
// only when it fixes both of the farm's fields.
var farmValues = [Farms]map[string]any{
	{
		"gpu_renderer":        "ANGLE (Google, Vulkan 1.3.0 (SwiftShader Device (Subzero) (0x0000C0DE)), SwiftShader driver)",
		"user_agent_platform": "Linux x86_64",
	},
	{
		"hardware_concurrency": 32,
		"timezone":             "Etc/UTC",
	},
	{
		"gpu_renderer":  "llvmpipe (LLVM 15.0.7, 256 bits)",
		"device_memory": 0.5,
	},
}

// draw draws one value of each trait; fixed values (a farm's) win.
func draw(rng *rand.Rand, fixed map[string]any) map[string]any {
	fp := map[string]any{}
	for _, t := range humanTraits {
		total := 0
		for _, c := range t.choices {
			total += c.weight
		}
		n := rng.IntN(total)
		for _, c := range t.choices {
			if n < c.weight {
				maps.Copy(fp, c.values)
				break
			}
			n -= c.weight
		}
	}
	maps.Copy(fp, fixed)
	return fp
}

// modal is the fingerprint of the most likely human: the heaviest choice of
// every trait (the first one on a tie).
func modal() map[string]any {
	fp := map[string]any{}
	for _, t := range humanTraits {
		best := t.choices[0]
		for _, c := range t.choices[1:] {
			if c.weight > best.weight {
				best = c
			}
		}
		maps.Copy(fp, best.values)
	}
	return fp
}

// The documentation address ranges the demo's synthetic IPs come from.
const (
	humanNet = "198.51.100."
	botNet   = "203.0.113."
)

// humanIP is the synthetic address of human i: the hosts 1 to 199 of
// humanNet, in turn.
func humanIP(i int) string { return fmt.Sprintf("%s%d", humanNet, 1+i%199) }

// botIP is the synthetic address of bot b of farm f: a few addresses of
// botNet per farm.
func botIP(f, b int) string { return fmt.Sprintf("%s%d", botNet, 10*f+b%5) }

// Generate builds the demo traffic of a seed through math/rand/v2's PCG:
// Humans humans who each send Method and, with probability
// ConversionRate, TargetMethod with the same fingerprint; then Farms farms
// of BotsPerFarm bots that send Method only; all in a shuffled order. The
// fresh bot is drawn last, so it never changes the traffic. The same seed
// always gives the same traffic.
func Generate(seed uint64) Traffic {
	rng := rand.New(rand.NewPCG(seed, seed^0x5eed))
	t := Traffic{Humans: Humans, Bots: Farms * BotsPerFarm}
	t.Events = make([]Event, 0, Humans+Humans/2+t.Bots)
	for i := range Humans {
		fp := draw(rng, nil)
		user, ip := fmt.Sprintf("demo-human-%04d", i+1), humanIP(i)
		t.Events = append(t.Events, Event{UserID: user, IP: ip, Method: Method, FP: fp})
		if rng.Float64() < ConversionRate {
			t.Events = append(t.Events, Event{UserID: user, IP: ip, Method: TargetMethod, FP: maps.Clone(fp)})
			t.Converted++
		}
	}
	for f := 1; f <= Farms; f++ {
		for b := range BotsPerFarm {
			t.Events = append(t.Events, Event{
				UserID: fmt.Sprintf("demo-bot-%d-%03d", f, b+1),
				IP:     botIP(f, b),
				Method: Method,
				FP:     draw(rng, farmValues[f-1]),
				Farm:   f,
			})
		}
	}
	rng.Shuffle(len(t.Events), func(i, j int) { t.Events[i], t.Events[j] = t.Events[j], t.Events[i] })
	t.FreshHuman = Event{UserID: "demo-fresh-human", IP: humanNet + "200", Method: Method, FP: modal()}
	t.FreshBot = Event{UserID: "demo-fresh-bot", IP: botNet + "200", Method: Method, FP: draw(rng, farmValues[0]), Farm: 1}
	return t
}

// FarmValue returns the value farm f (1 to Farms) holds for one of the
// fields it holds constant.
func FarmValue(f int, field string) any { return farmValues[f-1][field] }
