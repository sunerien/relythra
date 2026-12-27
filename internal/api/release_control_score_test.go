//go:build evaluation

package api

import (
	"testing"

	"github.com/Weiki886/relythra/internal/diagnosis"
)

func TestControlScoring(t *testing.T) {
	high := diagnosis.ReportCandidate{RuleID: diagnosis.RuleSlowQueryLatency, Confidence: "HIGH"}
	host := diagnosis.ReportCandidate{RuleID: diagnosis.RuleHostResourcePressure, Confidence: diagnosis.ConfidenceLow}
	for _, tc := range []struct {
		name                      string
		wantHost                  bool
		status                    string
		candidates                []diagnosis.ReportCandidate
		falseHigh, abstained, hit bool
	}{
		{"no evidence for release", false, diagnosis.StatusInconclusive, nil, false, true, false},
		{"false certainty", false, diagnosis.StatusCandidatesFound, []diagnosis.ReportCandidate{high}, true, false, false},
		{"mixed top three", true, diagnosis.StatusCandidatesFound, []diagnosis.ReportCandidate{host, high}, true, false, false},
		{"host outside top three", true, diagnosis.StatusCandidatesFound, []diagnosis.ReportCandidate{{}, {}, {}, host}, false, false, false},
		{"host correctly ranked", true, diagnosis.StatusCandidatesFound, []diagnosis.ReportCandidate{host}, false, false, true},
		{"abstention on pressure", true, diagnosis.StatusInconclusive, nil, false, false, false},
		{"contradictory result", false, diagnosis.StatusInconclusive, []diagnosis.ReportCandidate{host}, false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := scoreControl(tc.wantHost, tc.status, tc.candidates)
			if s.FalseHigh != tc.falseHigh || s.CorrectAbstention != tc.abstained || s.TopThree != tc.hit {
				t.Fatalf("unexpected score %+v", s)
			}
		})
	}
}

func TestControlScoringWrongHighWithoutHostProof(t *testing.T) {
	r := controlReceipt{Case: pressureControl, Report: diagnosis.Report{
		Status:     diagnosis.StatusCandidatesFound,
		Candidates: []diagnosis.ReportCandidate{{RuleID: diagnosis.RuleSlowQueryLatency, Confidence: diagnosis.ConfidenceHigh}},
	}}
	if r.grade(true, nil) || !r.Score.FalseHigh || r.Score.TopThree {
		t.Fatalf("lost failed prediction: %+v", r.Score)
	}
}

// The two negative controls require abstention. The host control expects
// a cautious signal, never a definitive fault or release attribution.
type controlScore struct {
	FalseHigh         bool `json:"false_high_confidence"`
	CorrectAbstention bool `json:"correct_abstention"`
	TopThree          bool `json:"top3"`
}

func scoreControl(wantHost bool, status string, candidates []diagnosis.ReportCandidate) controlScore {
	var score controlScore
	for rank, c := range candidates {
		if c.Confidence == diagnosis.ConfidenceHigh {
			return controlScore{FalseHigh: true}
		}
		if wantHost && status == diagnosis.StatusCandidatesFound && rank < 3 && c.RuleID == diagnosis.RuleHostResourcePressure {
			score.TopThree = true
		}
	}
	score.CorrectAbstention = !wantHost && status == diagnosis.StatusInconclusive && len(candidates) == 0
	return score
}
