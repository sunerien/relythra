package diagnosis

import (
	"encoding/json"

	"github.com/Weiki886/relythra/internal/connector/loki"
	"github.com/Weiki886/relythra/internal/datasource"
)

func completeLokiPage(item Evidence) []loki.Entry {
	var query struct {
		FirstPage bool    `json:"first_page"`
		Direction string  `json:"direction"`
		Severity  *string `json:"severity"`
		Limit     int     `json:"limit"`
	}
	var page struct {
		lokiSummary
		Warnings []string `json:"warnings"`
		HasMore  *bool    `json:"has_more"`
		Partial  *bool    `json:"partial"`
		Empty    *bool    `json:"empty"`
		TimeSkew *bool    `json:"time_skew"`
	}
	// A final continuation page also has no next cursor. Historical pages
	// without explicit first-page provenance cannot establish full coverage.
	if json.Unmarshal(item.QueryParameters, &query) != nil || !query.FirstPage || query.Direction != "backward" || query.Severity == nil || *query.Severity != "" ||
		query.Limit > datasource.DefaultQueryLimit || json.Unmarshal(item.ValueSummary, &page) != nil || len(page.Warnings) > 0 ||
		page.HasMore == nil || *page.HasMore || page.Partial == nil || *page.Partial || page.Empty == nil || *page.Empty || page.TimeSkew == nil || *page.TimeSkew ||
		len(page.Entries) == 0 || len(page.Entries) > query.Limit {
		return nil
	}
	return page.Entries
}
