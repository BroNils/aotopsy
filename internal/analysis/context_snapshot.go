package analysis

// AnalysisContextFromSnapshot projects an already-loaded SnapshotContext into
// an AnalysisContext without reopening the input. It exists for callers that
// must parse with their own dartfmt mode (funcdiff parses strictly) yet need
// the same symbol and entry-point maps LoadContext builds. The caller keeps
// ownership of sc.Bin: close sc, not the returned context.
func AnalysisContextFromSnapshot(sc *SnapshotContext) (*AnalysisContext, error) {
	return analysisContextFromSnapshot(sc)
}
