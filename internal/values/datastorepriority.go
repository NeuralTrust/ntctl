package values

// DatastorePriorityAvailable reports whether a chart whose default values are
// defaults knows global.datastorePriorityClassName. Older charts ignore the
// key, so setting it there would protect nothing.
func DatastorePriorityAvailable(defaults map[string]any) bool {
	_, ok := Get(defaults, "global", "datastorePriorityClassName").(string)
	return ok
}
