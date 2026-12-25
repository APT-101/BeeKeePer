package server

import "testing"

func TestFindingNeedsEvidence(t *testing.T) {
	cases := []struct {
		name    string
		payload string
		want    bool
	}{
		{"structured-with-poc", `{"severity":"high","evidence":{"poc":"curl ..."}}`, false},
		{"structured-empty-poc", `{"severity":"high","evidence":{"poc":""}}`, true},
		{"structured-no-poc-key", `{"severity":"critical","evidence":{"by":"w"}}`, true},
		{"string-evidence-high", `{"severity":"high","evidence":"only prose"}`, true},
		{"string-evidence-info", `{"severity":"info","evidence":"声明"}`, false},
		{"low-skip", `{"severity":"low","evidence":"x"}`, false},
		{"confirm-action-skip-low-info", `{"severity":"信息"}`, false},
		{"no-severity", `{"name":"x"}`, true},
	}
	for _, c := range cases {
		if got := findingNeedsEvidence([]byte(c.payload)); got != c.want {
			t.Fatalf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}

func TestFindingPayloadState(t *testing.T) {
	cases := []struct {
		payload string
		want    string
	}{
		{`{"state":"needs_validation"}`, "needs_validation"},
		{`{"state":"Confirmed"}`, "confirmed"},
		{`{"state":" rejected "}`, "rejected"},
		{`{"name":"x"}`, ""},
		{`not json`, ""},
	}
	for _, c := range cases {
		if got := findingPayloadState([]byte(c.payload)); got != c.want {
			t.Fatalf("payload=%s got %q want %q", c.payload, got, c.want)
		}
	}
}
