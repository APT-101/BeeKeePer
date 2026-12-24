package server

import "testing"

func TestParseGoalJudgeVerdict(t *testing.T) {
	cases := []struct {
		name     string
		text     string
		wantOK   bool
		wantSat  bool
		wantBlk  string
		wantMiss int
	}{
		{"plain", `{"satisfied": true, "blocker":"goal_not_met_yet", "reason":"ok"}`, true, true, "none", 0},
		{"fenced", "```json\n{\"satisfied\": false, \"blocker\": \"missing_evidence\", \"reason\": \"缺 PoC\", \"missing\": [\"a\",\"b\"]}\n```", true, false, "missing_evidence", 2},
		{"fenced-no-lang", "```\n{\"satisfied\": false, \"blocker\": \"goal_not_met_yet\"}\n```", true, false, "goal_not_met_yet", 0},
		{"unknown-blocker-normalized", `{"satisfied": false, "blocker": "weird"}`, true, false, "goal_not_met_yet", 0},
		{"empty-blocker-normalized", `{"satisfied": false, "blocker": ""}`, true, false, "goal_not_met_yet", 0},
		{"garbage", "not json at all", false, false, "", 0},
		{"prose-around-json", "Here you go: {\"satisfied\": true, \"blocker\": \"missing_evidence\", \"reason\": \"done\"} thanks", true, true, "none", 0},
	}
	for _, c := range cases {
		v, err := parseGoalJudgeVerdict(c.text)
		if (err == nil) != c.wantOK {
			t.Fatalf("%s: ok mismatch err=%v", c.name, err)
		}
		if err != nil {
			continue
		}
		if v.Satisfied != c.wantSat {
			t.Fatalf("%s: satisfied=%v want %v", c.name, v.Satisfied, c.wantSat)
		}
		if v.Blocker != c.wantBlk {
			t.Fatalf("%s: blocker=%q want %q", c.name, v.Blocker, c.wantBlk)
		}
		if len(v.Missing) != c.wantMiss {
			t.Fatalf("%s: missing=%v want len %d", c.name, v.Missing, c.wantMiss)
		}
	}
}

func TestGoalJudgeBlockersSet(t *testing.T) {
	for _, b := range []string{"none", "missing_evidence", "needs_user_input", "run_failed", "external_wait", "goal_not_met_yet"} {
		if !goalJudgeBlockers[b] {
			t.Fatalf("blocker %q missing from set", b)
		}
	}
}