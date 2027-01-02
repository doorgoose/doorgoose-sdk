package guardgo

import (
	"math"
	"strings"
	"testing"
)

func TestReadBodyPrefixTakesTheLargestDeclaredLength(t *testing.T) {
	got, err := readBodyPrefix(strings.NewReader("small"), 1<<20, math.MaxInt64)
	if err != nil || string(got) != "small" {
		t.Fatalf("got %q, %v", got, err)
	}
}
