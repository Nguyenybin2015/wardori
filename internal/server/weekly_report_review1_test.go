package server

import (
	"testing"
	"time"
)

func TestReportHasNoTimeToFixWhileTrendsAreOff(t *testing.T) {
	t.Parallel()
	c := newEnv(t, nil).login("acme", "a@example.com", "admin")
	c.put(c.oldProject("app", "", day), time.Now(), some{n: 1, severity: "high", status: "fixed", seen: 20 * day, fixed: 10 * day})
	for _, on := range []bool{true, false} {
		c.turn(on, "trends")
		if _, body := c.file("/api/report"); hasFold(body, "average") != on {
			t.Errorf("trends %t: the average time to fix is there: %t", on, !on)
		}
	}
}
