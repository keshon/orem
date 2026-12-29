package deployment

import (
	"slices"
	"testing"
)

func TestBuildActiveServices(t *testing.T) {
	t.Setenv("STACK_PANEL", "on")
	t.Setenv("STACK_ENROLLMENT", "on")
	for _, services := range [][]string{{"naive", "panel"}, {"naive", "auth", "panel", "enrollment-issuer"}} {
		got, err := buildServices(services)
		if err != nil || !slices.Equal(got, append([]string{"build"}, services...)) {
			t.Fatalf("build %v: %v", got, err)
		}
	}
	if _, err := buildServices([]string{"naive"}); err == nil {
		t.Fatal("missing panel accepted")
	}
}
