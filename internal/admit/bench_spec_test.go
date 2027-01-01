package admit

import (
	"bufio"
	"encoding/json"
	"os"
	"slices"
	"testing"
	"time"
)

type benchRow struct {
	Eco    Ecosystem `json:"eco"`
	Name   string    `json:"name"`
	Label  string    `json:"label"` // bad or good
	Source string    `json:"source"`
	Facts  *facts    `json:"facts,omitempty"` // recorded from the live registry
}

func benchRows(t *testing.T, file string) []benchRow {
	t.Helper()
	f, err := os.Open("testdata/" + file)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var rows []benchRow
	s := bufio.NewScanner(f)
	for s.Scan() {
		var r benchRow
		if err := json.Unmarshal(s.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		rows = append(rows, r)
	}
	return rows
}

// TestBenchPrecisionRecall runs the whole path offline: recorded facts are put
// in the cache and flagged means WARN or BLOCK.
func TestBenchPrecisionRecall(t *testing.T) { benchmark(t, "admit_bench.jsonl", 100) }

// TestBenchHoldout uses names that were recorded after the weights were set.
func TestBenchHoldout(t *testing.T) { benchmark(t, "admit_holdout.jsonl", 100) }

func benchmark(t *testing.T, file string, atLeast int) {
	rows := benchRows(t, file)
	useFake(t, nil)
	at := time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)
	now = func() time.Time { return at }
	var tp, fp, fn, tn, blocked, bad int
	var took []time.Duration
	for _, r := range rows {
		if r.Facts == nil {
			t.Fatalf("%s has no recorded facts", r.Name)
		}
		c := loadCache()
		c.put(cacheKey(r.Eco, normalize(r.Eco, r.Name), ""), *r.Facts)
		c.save()
		start := time.Now()
		d := decide(t, Request{Ecosystem: r.Eco, Offline: true, Packages: []Spec{{Name: r.Name}}})
		took = append(took, time.Since(start))
		if d.Verdict == Unknown {
			t.Errorf("%s %s: unknown (%s)", r.Eco, r.Name, d.Reason)
		}
		flagged := d.Verdict == Warn || d.Verdict == Block
		switch {
		case r.Label == "bad":
			bad++
			if d.Verdict == Block {
				blocked++
			}
			if flagged {
				tp++
			} else {
				fn++
				t.Logf("missed: %s %s %v", r.Eco, r.Name, ids(d))
			}
		case flagged:
			fp++
			t.Logf("false alarm: %s %s %s %v", r.Eco, r.Name, d.Verdict, ids(d))
		default:
			tn++
		}
	}
	if bad < atLeast || fp+tn < atLeast {
		t.Fatalf("benchmark too small: %d bad, %d good", bad, fp+tn)
	}
	precision, recall := float64(tp)/float64(tp+fp), float64(tp)/float64(tp+fn)
	slices.Sort(took)
	median := took[len(took)/2]
	t.Logf("n=%d bad=%d good=%d tp=%d fp=%d fn=%d precision=%.3f recall=%.3f block-recall=%.3f median=%v p95=%v",
		len(rows), bad, fp+tn, tp, fp, fn, precision, recall, float64(blocked)/float64(bad), median, took[len(took)*95/100])
	if !(precision >= 0.90) || !(recall >= 0.80) || median >= 2*time.Second {
		t.Errorf("precision %.3f, recall %.3f, median %v", precision, recall, median)
	}
}

// TestBenchNamesOnly reports how much the name matcher finds by itself, as if
// every bad name were still published and looked established. Only the
// precision of the matcher is required; its recall is low by nature.
func TestBenchNamesOnly(t *testing.T) {
	var hit, bad, falsePos, good int
	for _, r := range benchRows(t, "admit_bench.jsonl") {
		_, ok := combosquat(r.Eco, r.Name)
		ok = ok && !isPopular(r.Eco, r.Name)
		if r.Label == "bad" {
			bad++
			if ok {
				hit++
			}
		} else {
			good++
			if ok {
				falsePos++
			}
		}
	}
	t.Logf("name matcher alone: %d/%d bad, %d/%d good matched", hit, bad, falsePos, good)
	if float64(falsePos) > 0.10*float64(good) {
		t.Errorf("matcher flags %d of %d legitimate names", falsePos, good)
	}
}
