package assess

import (
	"math"
	"testing"
)

func TestChanceOfMore(t *testing.T) {
	for _, c := range []struct {
		a, b int
		want float64
	}{{5, 0, 0.030}, {4, 0, 0.062}, {7, 1, 0.034}, {6, 1, 0.061}, {9, 2, 0.031}, {0, 0, 1}} {
		if got := chanceOfMore(c.a, 200, c.b, 200); math.Abs(got-c.want) > 0.0006 {
			t.Errorf("%d against %d of 200: %.4f, want %.3f", c.a, c.b, got, c.want)
		}
	}
}
