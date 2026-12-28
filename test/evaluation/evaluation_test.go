package main

import (
	"context"
	"encoding/json"
	"io/fs"
	"os"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/Weiki886/relythra/internal/diagnosis"
	"github.com/Weiki886/relythra/internal/model"
)

func TestScoring(t *testing.T) {
	suite, err := load(os.DirFS("cases"))
	if err != nil {
		t.Fatal(err)
	}
	c := suite[5]
	hit := pick{"SERVICE", serviceID, "slow-query", "LOW", []string{uid(5)}, nil}
	refs := []diagnosis.InputEvidence{{EvidenceID: uid(5)}}
	wrong := hit
	wrong.EntityID = hostID
	got := grade(c, false, diagnosis.StatusCandidatesFound, []pick{wrong, hit}, refs)
	if got.Top1 || !got.Top3 || got.Required != 4 {
		t.Fatal(got)
	}
	if grade(c, false, diagnosis.StatusCandidatesFound, []pick{wrong, wrong, wrong, hit}, refs).Top3 {
		t.Fatal("fourth counted")
	}
	if grade(c, true, diagnosis.StatusInconclusive, []pick{wrong}, refs).Abstained || !grade(c, true, diagnosis.StatusInconclusive, nil, nil).Abstained {
		t.Fatal("abstention")
	}
	high := wrong
	high.Confidence = "HIGH"
	if !grade(suite[1], false, diagnosis.StatusCandidatesFound, []pick{hit, high}, refs).FalseHigh {
		t.Fatal("lost erroneous HIGH")
	}
	if !gate(8, 10, 80, false) || gate(0, 0, 90, false) || gate(2, 10, 10, true) || !gate(1, 10, 10, true) {
		t.Fatal("thresholds")
	}
}

func TestLockedCases(t *testing.T) {
	files := fstest.MapFS{}
	err := fs.WalkDir(os.DirFS("cases"), ".", func(n string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, e := os.ReadFile("cases/" + n)
		files[n] = &fstest.MapFile{Data: b}
		return e
	})
	if err != nil {
		t.Fatal(err)
	}
	key := "inventory-slow-sql/v1.json"
	if _, err := load(files); err != nil {
		t.Fatal(err)
	}
	files[key].Data = []byte(strings.Replace(string(files[key].Data), "09:30", "09:31", 1))
	if _, err := load(files); err == nil {
		t.Error("window drift")
	}
	delete(files, key)
	if _, err := load(files); err == nil {
		t.Error("missing case")
	}
}

func TestLeakBlocksModel(t *testing.T) {
	suite, err := load(os.DirFS("cases"))
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"expectedRootCause", "test-only:inventory", suite[2].ExpectedRootCause.Summary, "Bearer synthetic-value", "allowed_variants", suite[5].AllowedVariants[0]} {
		input, _ := json.Marshal(map[string]any{"nested": []string{leak}})
		client := &guarded{check: guard(suite)}
		if _, err := client.Suggest(context.Background(), model.NewRequest(modelName, input)); err == nil || !client.blocked {
			t.Fatal("model received restricted data")
		}
	}
}
