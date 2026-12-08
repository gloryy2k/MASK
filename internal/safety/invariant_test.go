package safety

import (
	"go/build"
	"testing"
)

// TestNoNetworkOrExecImports is CONTRACTS §10 invariant 3 (no-auto-follow),
// enforced structurally rather than by convention: this package is where
// target content gets fenced, so it must be physically incapable of making
// a network call or exec'ing a string pulled from that content. Fails the
// build the moment anyone adds such an import here, regardless of what the
// code around it does.
func TestNoNetworkOrExecImports(t *testing.T) {
	pkg, err := build.ImportDir(".", 0) // production files only, test imports excluded
	if err != nil {
		t.Fatal(err)
	}
	forbidden := map[string]bool{"net": true, "net/http": true, "os/exec": true}
	for _, imp := range pkg.Imports {
		if forbidden[imp] {
			t.Fatalf("internal/safety must never import %q (no-auto-follow invariant, CONTRACTS §10)", imp)
		}
	}
}
