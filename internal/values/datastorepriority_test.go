package values

import "testing"

func TestDatastorePriorityAvailable(t *testing.T) {
	if DatastorePriorityAvailable(vals(map[string]any{"nodeSelector": map[string]any{}})) {
		t.Error("a chart without the key reported the setting")
	}
	// The chart's default is empty: the key itself says the chart knows it.
	if !DatastorePriorityAvailable(vals(map[string]any{"datastorePriorityClassName": ""})) {
		t.Error("a chart with the key did not report the setting")
	}
}
