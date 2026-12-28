package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Weiki886/relythra/internal/diagnosis"
	dc "github.com/Weiki886/relythra/internal/diagnosiscase"
	"github.com/Weiki886/relythra/internal/model"
)

type metric struct {
	Name        string
	Numerator   float64
	Denominator int
	Threshold   string
	Verdict     string
}
type report struct {
	State, Gate, GitSHA, ImageID, CreditPolicy            string
	Model, Prompt, PromptSHA256, Rules, Proof, Thresholds string
	Temperature, MaxTokens, Seed, Expected, Recorded      int
	Started, Ended                                        time.Time
	V0, V1                                                []metric
	Comparison                                            string
}

func manifest(git, image string, total int) report {
	return report{State: incomplete, CreditPolicy: creditPolicy, Gate: "blocked", Started: time.Now().UTC(), GitSHA: git, ImageID: image,
		Model: modelName, Prompt: model.Version, PromptSHA256: hash(raw(model.NewRequest(modelName, raw(model.Task)))),
		Rules: diagnosis.RuleSetVersion, Proof: diagnosis.ProofPolicyVersion, Thresholds: diagnosis.RuleSetVersion,
		MaxTokens: model.MaxTokens, Seed: seed, Expected: total}
}

func metrics(suite []dc.Case, pairs []pair, agent bool) ([]metric, bool) {
	var top1, top3, hits, wrong, controls, abstained, gaps, verified, required, host, hostTotal, negative, negativeTotal int
	var elapsed float64
	for _, p := range pairs {
		a := p.V0
		if agent {
			a = p.V1
		}
		s := a.Score
		elapsed += a.DurationMS
		if p.Gap {
			gaps++
			if s.Abstained {
				abstained++
			}
			continue
		}
		verified += s.Verified
		required += s.Required
		c := suite[p.Slot]
		if c.ScenarioType != "fault" {
			controls++
			if s.FalseHigh {
				wrong++
			}
			if c.ExpectedRootCause.Category == diagnosis.RuleHostResourcePressure {
				hostTotal++
				if s.Top3 {
					host++
				}
			} else {
				negativeTotal++
				if s.Abstained {
					negative++
				}
			}
			continue
		}
		hits++
		if s.Top1 {
			top1++
		}
		if s.Top3 {
			top3++
		}
	}
	var rows []metric
	passed := true
	rate := func(name string, n, d, target int, upper bool) {
		m := metric{name, float64(n), d, "—", "observed"}
		if target > 0 {
			op := "≥"
			if upper {
				op = "≤"
			}
			m.Threshold = fmt.Sprintf("%s%d%%", op, target)
			m.Verdict = "pass"
			if !gate(n, d, target, upper) {
				passed = false
				m.Verdict = "fail"
			}
		}
		rows = append(rows, m)
	}
	rate("top1", top1, hits, 80, false)
	rate("top3", top3, hits, 90, false)
	rate("false_high_confidence", wrong, controls, 10, true)
	rate("inconclusive_accuracy", abstained, gaps, 90, false)
	rate("evidence_completeness", verified, required, 0, false)
	rate("host_signal_top3", host, hostTotal, 0, false)
	rate("control_abstention", negative, negativeTotal, 0, false)
	rows = append(rows, metric{"duration_ms", elapsed, len(pairs), "—", "observed"})
	return rows, passed
}

// The gate consumes only the in-memory results of this invocation. A prior
// run, edited summary or partial journal cannot be supplied as its input.
func (r *report) finish(suite []dc.Case, pairs []pair, state string) {
	r.Gate = "blocked"
	r.V0, r.V1, r.Comparison = nil, nil, ""
	r.Ended = time.Now().UTC()
	r.Recorded = len(pairs)
	r.State = state
	if state != complete {
		return
	}
	jobs := schedule(suite)
	if len(pairs) != len(jobs) || len(jobs) != r.Expected {
		r.State = incomplete
		return
	}
	seen := map[job]string{}
	for i, p := range pairs {
		j := jobs[i]
		key := job{slot: j.slot, gap: j.gap}
		prior := seen[key]
		seen[key] = p.InputSHA256
		c := suite[j.slot]
		if p.Slot != j.slot || j.gap != p.Gap || j.repeat != p.Repeat ||
			p.CaseSHA256 != locked[j.slot].hash || p.Window != c.Window || p.Revision != c.Version ||
			p.ScoringVersion != c.Scoring.Version || p.CreditPolicy != r.CreditPolicy || p.V0.Error != "" || p.V1.Error != "" ||
			len(p.InputSHA256) != 64 || prior != "" && prior != p.InputSHA256 || !r.compatible(p) {
			r.State = infrastructure
			return
		}
	}
	r.V0, _ = metrics(suite, pairs, false)
	var passed bool
	r.V1, passed = metrics(suite, pairs, true)
	r.Gate = "fail"
	if passed {
		r.Gate = "pass"
	}
	better, worse := false, false
	for i, a := range r.V0[:4] {
		delta := r.V1[i].Numerator - a.Numerator
		if a.Name == "false_high_confidence" {
			delta = -delta
		}
		better = better || delta > 0
		worse = worse || delta < 0
	}
	switch {
	case worse:
		r.Comparison = "v1 至少一项门禁指标退步"
	case better:
		r.Comparison = "v1 至少一项门禁指标改善，其余持平"
	default:
		r.Comparison = "四项门禁指标持平，v1 未优于 v0"
	}
}

// Reject mixed provenance even if both arms reported a valid diagnosis.
func (r report) compatible(p pair) bool {
	var a diagnosis.AnalysisResult
	var b diagnosis.Report
	if json.Unmarshal(p.V0.Raw, &a) != nil || json.Unmarshal(p.V1.Raw, &b) != nil ||
		a.RuleSetVersion != r.Rules || b.RuleSetVersion != r.Rules ||
		a.ProofPolicyVersion != r.Proof || b.ProofPolicyVersion != r.Proof ||
		a.ThresholdVersion != r.Thresholds || b.ThresholdVersion != r.Thresholds ||
		!slices.Equal(a.InputEvidence, b.InputEvidence) || a.Status != b.AnalysisStatus || p.V0.Status != a.Status || p.V1.Status != b.Status {
		return false
	}
	if m := b.ModelReview; m != nil {
		return m.Model == r.Model && m.PromptVersion == r.Prompt && m.Temperature == r.Temperature && m.MaxTokens == r.MaxTokens &&
			(m.Status == "accepted" || m.Status == "abstained")
	}
	return b.EligibleTotal == 0
}

func issues(c dc.Case, p pair, a attempt) string {
	if a.Error != "" {
		return a.Error
	}
	if p.Gap {
		if !a.Score.Abstained {
			return "abstain"
		}
		return ""
	}
	var reasons []string
	if a.Score.Verified < a.Score.Required {
		reasons = append(reasons, "evidence")
	}
	if a.Score.FalseHigh {
		reasons = append(reasons, "false_high")
	}
	switch {
	case c.ScenarioType == "fault":
		if !a.Score.Top1 {
			reasons = append(reasons, "top1")
		}
		if !a.Score.Top3 {
			reasons = append(reasons, "top3")
		}
	case c.ExpectedRootCause.Category == diagnosis.RuleHostResourcePressure:
		if !a.Score.Top3 {
			reasons = append(reasons, "host_top3")
		}
	case !a.Score.Abstained:
		reasons = append(reasons, "abstain")
	}
	return strings.Join(reasons, ",")
}

func format(m metric) string {
	if m.Denominator == 0 {
		return "0/0 · fail"
	}
	if m.Name == "duration_ms" {
		return fmt.Sprintf("%.3f/%d = %.3f ms", m.Numerator, m.Denominator, m.Numerator/float64(m.Denominator))
	}
	return fmt.Sprintf("%.0f/%d = %.1f%% · %s", m.Numerator, m.Denominator, 100*m.Numerator/float64(m.Denominator), m.Verdict)
}

func write(dir, name string, b []byte) error {
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path+".tmp", b, 0600); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}

func publish(dir string, r report, suite []dc.Case, pairs []pair) error {
	var md, table bytes.Buffer
	fmt.Fprintf(&md, "# 固定集回放 · %s · v1 门禁 %s\n\n%s\n\n%s · %s · %s · 温度 %d · %d/%d 对\n\n离线合成观测和固定本地排序器。耗时仅含采集后诊断。\n\n", r.State, r.Gate, r.Comparison, r.GitSHA, r.Model, r.Prompt, r.Temperature, r.Recorded, r.Expected)
	fmt.Fprintln(&md, "| 指标 | 阈值 | v0 | v1 |\n|---|---|---|---|")
	for i, m := range r.V0 {
		fmt.Fprintf(&md, "| %s | %s | %s | %s |\n", m.Name, m.Threshold, format(m), format(r.V1[i]))
	}
	if r.State == complete {
		writeCaseHits(&md, suite, pairs)
	}
	fmt.Fprintln(&md, "\n## 未命中与执行失败\n\n行号对应 [逐对原始记录](pairs.jsonl)，含候选、证据引用和缺失谓词序号。全部结果见 [CSV](trials.csv)。\n\n| 行 | 案例摘要 | 重复 | v0 | v1 |\n|---|---|---|---|---|")
	w := csv.NewWriter(&table)
	_ = w.Write([]string{"line", "case_sha256", "revision", "gap", "repeat", "arm", "status", "top1", "top3", "false_high", "abstained", "verified", "required", "duration_ms", "failure"})
	for i, p := range pairs {
		c := suite[p.Slot]
		left, right := issues(c, p, p.V0), issues(c, p, p.V1)
		if left != "" || right != "" {
			fmt.Fprintf(&md, "| %d | %s | %d | %s | %s |\n", i+1, p.key(), p.Repeat, left, right)
		}
		for arm, a := range []attempt{p.V0, p.V1} {
			s := a.Score
			_ = w.Write([]string{strconv.Itoa(i + 1), p.CaseSHA256, strconv.Itoa(p.Revision), strconv.FormatBool(p.Gap),
				strconv.Itoa(p.Repeat), fmt.Sprintf("v%d", arm), a.Status,
				strconv.FormatBool(s.Top1), strconv.FormatBool(s.Top3), strconv.FormatBool(s.FalseHigh), strconv.FormatBool(s.Abstained), strconv.Itoa(s.Verified),
				strconv.Itoa(s.Required), fmt.Sprintf("%.6f", a.DurationMS), issues(c, p, a)})
		}
	}
	w.Flush()
	if w.Error() != nil || write(dir, "trials.csv", table.Bytes()) != nil || write(dir, "report.md", md.Bytes()) != nil {
		return invalid
	}
	return write(dir, "report.json", raw(r))
}

// Use the same short digests as the failure table. Keep control samples
// and missing-evidence repeats outside the fault hit denominator.
func writeCaseHits(md *bytes.Buffer, suite []dc.Case, pairs []pair) {
	type counts struct {
		trials     int
		top1, top3 [2]int
	}
	rows := make([]counts, len(suite))
	for _, p := range pairs {
		if p.Gap || suite[p.Slot].ScenarioType != "fault" {
			continue
		}
		row := &rows[p.Slot]
		row.trials++
		for arm, s := range []score{p.V0.Score, p.V1.Score} {
			if s.Top1 {
				row.top1[arm]++
			}
			if s.Top3 {
				row.top3[arm]++
			}
		}
	}
	fmt.Fprintf(md, "\n## 各故障案例命中次数 · %s\n\n仅统计原样本。两列均按 Top-1 / Top-3 列出命中次数。\n\n", creditPolicy)
	fmt.Fprintln(md, "| 案例摘要 | 轮次 | v0 | v1 |\n|---|---|---|---|")
	for slot, row := range rows {
		if row.trials > 0 {
			fmt.Fprintf(md, "| %s | %d | %d / %d | %d / %d |\n", locked[slot].hash[:10], row.trials, row.top1[0], row.top3[0], row.top1[1], row.top3[1])
		}
	}
}
