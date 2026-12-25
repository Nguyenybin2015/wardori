// Package intel adds exploit intelligence to findings: EPSS scores from FIRST
// and membership of the CISA Known Exploited Vulnerabilities catalogue. Only
// CVE ids leave the machine.
package intel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

// Feed addresses, overridable in tests.
var (
	EPSSURL = "https://api.first.org/data/v1/epss"
	// KEVURLs are tried in order. cisa.gov rejects some networks and clients;
	// the second address is CISA's own mirror of the same file.
	KEVURLs = []string{
		"https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
		"https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json",
	}
)

const (
	cacheTTL    = 24 * time.Hour
	staleWarn   = 7 * 24 * time.Hour  // older data still counts, but the caller is told
	cachePrune  = 90 * 24 * time.Hour // EPSS entries unused for this long are dropped
	batchSize   = 100                 // the API caps both the page size and the parameter length
	parallel    = 4
	maxEPSSBody = 4 << 20
	maxKEVBody  = 64 << 20
	maxCache    = 64 << 20
)

var (
	client = &http.Client{Timeout: 30 * time.Second}
	cveRE  = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)
	now    = time.Now
)

type epssEntry struct {
	Score   float64   `json:"score"` // 0 when FIRST has no score
	Fetched time.Time `json:"fetched"`
}

type kevCache struct {
	Fetched time.Time `json:"fetched"`
	CVEs    []string  `json:"cves"`
}

// Enrich sets EPSS and KEV in place. An error means some data is missing or
// old; whatever could be found has still been set.
func Enrich(ctx context.Context, fs []model.Finding) error {
	perFinding := make([][]string, len(fs))
	wanted := map[string]bool{}
	for i := range fs {
		perFinding[i] = cves(&fs[i])
		for _, id := range perFinding[i] {
			wanted[id] = true
		}
	}
	if len(wanted) == 0 {
		return nil
	}

	var (
		wg              sync.WaitGroup
		scores          map[string]epssEntry
		exploited       map[string]bool
		epssErr, kevErr error
	)
	wg.Go(func() { scores, epssErr = loadEPSS(ctx, wanted) })
	wg.Go(func() { exploited, kevErr = loadKEV(ctx) })
	wg.Wait()

	for i, ids := range perFinding {
		for _, id := range ids {
			fs[i].EPSS = max(fs[i].EPSS, scores[id].Score)
			fs[i].KEV = fs[i].KEV || exploited[id]
		}
	}
	return errors.Join(epssErr, kevErr)
}

func cves(f *model.Finding) []string {
	var out []string
	for _, id := range append([]string{f.RuleID}, f.Aliases...) {
		id = strings.ToUpper(strings.TrimSpace(id))
		if cveRE.MatchString(id) && !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	return out
}

func fresh(t time.Time) bool {
	age := now().Sub(t)
	return age >= 0 && age < cacheTTL
}

func loadEPSS(ctx context.Context, wanted map[string]bool) (map[string]epssEntry, error) {
	cache := map[string]epssEntry{}
	readCache("epss.json", &cache)
	if cache == nil { // the file held "null"
		cache = map[string]epssEntry{}
	}

	var need []string
	for id := range wanted {
		if !fresh(cache[id].Fetched) {
			need = append(need, id)
		}
	}
	if len(need) == 0 {
		return cache, nil
	}
	slices.Sort(need)

	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		firstErr error
		slots    = make(chan struct{}, parallel)
		fetched  = now().UTC()
	)
	// After one failure the rest would most likely time out as well.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	for batch := range slices.Chunk(need, batchSize) {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			got, err := fetchEPSS(ctx, batch)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				cancel()
				return
			}
			for _, id := range batch {
				cache[id] = epssEntry{Score: got[id], Fetched: fetched}
			}
		})
	}
	wg.Wait()

	for id, e := range cache {
		if now().Sub(e.Fetched) > cachePrune && !wanted[id] {
			delete(cache, id)
		}
	}
	writeCache("epss.json", cache)

	if firstErr == nil {
		return cache, nil
	}
	missing, old := 0, 0
	for id := range wanted {
		switch e, ok := cache[id]; {
		case !ok:
			missing++
		case now().Sub(e.Fetched) > staleWarn:
			old++
		}
	}
	if missing+old == 0 {
		return cache, nil
	}
	return cache, fmt.Errorf("EPSS: no score for %d of %d CVEs, %d more older than a week: %w", missing, len(wanted), old, firstErr)
}

func fetchEPSS(ctx context.Context, ids []string) (map[string]float64, error) {
	q := url.Values{"cve": {strings.Join(ids, ",")}, "limit": {strconv.Itoa(batchSize)}}
	var body struct {
		Status string `json:"status"`
		Data   []struct {
			CVE  string `json:"cve"`
			EPSS string `json:"epss"`
		} `json:"data"`
	}
	if err := getJSON(ctx, EPSSURL+"?"+q.Encode(), maxEPSSBody, &body); err != nil {
		return nil, err
	}
	if body.Status != "OK" {
		return nil, fmt.Errorf("API status %q", body.Status)
	}
	out := make(map[string]float64, len(body.Data))
	for _, d := range body.Data {
		score, err := strconv.ParseFloat(d.EPSS, 64)
		if err != nil || !(score >= 0 && score <= 1) {
			return nil, fmt.Errorf("invalid score %q for %q", d.EPSS, d.CVE)
		}
		out[d.CVE] = score
	}
	return out, nil
}

func loadKEV(ctx context.Context) (map[string]bool, error) {
	var cache kevCache
	readCache("kev.json", &cache)
	var err error
	if !fresh(cache.Fetched) || len(cache.CVEs) == 0 {
		var ids []string
		if ids, err = fetchKEV(ctx); err == nil {
			cache = kevCache{Fetched: now().UTC(), CVEs: ids}
			writeCache("kev.json", cache)
		}
	}
	set := make(map[string]bool, len(cache.CVEs))
	for _, id := range cache.CVEs {
		set[id] = true
	}
	switch {
	case err == nil:
		return set, nil
	case len(set) == 0:
		return set, fmt.Errorf("CISA KEV: %w", err)
	case now().Sub(cache.Fetched) > staleWarn:
		return set, fmt.Errorf("CISA KEV: using data from %s: %w", cache.Fetched.Format(time.DateOnly), err)
	}
	return set, nil
}

func fetchKEV(ctx context.Context) ([]string, error) {
	var errs []error
	for _, u := range KEVURLs {
		var body struct {
			Vulnerabilities []struct {
				CVEID string `json:"cveID"`
			} `json:"vulnerabilities"`
		}
		if err := getJSON(ctx, u, maxKEVBody, &body); err != nil {
			errs = append(errs, err)
			continue
		}
		var ids []string
		for _, v := range body.Vulnerabilities {
			if id := strings.ToUpper(v.CVEID); cveRE.MatchString(id) {
				ids = append(ids, id)
			}
		}
		if len(ids) == 0 {
			errs = append(errs, errors.New("the catalogue is empty"))
			continue
		}
		return ids, nil
	}
	return nil, errors.Join(errs...)
}

func getJSON(ctx context.Context, address string, limit int64, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "wardori")
	resp, err := client.Do(req)
	if err != nil {
		if ue, ok := errors.AsType[*url.Error](err); ok {
			err = ue.Err // the URL carries up to 100 CVE ids
		}
		return fmt.Errorf("%s: %w", req.URL.Host, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: HTTP %d", req.URL.Host, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return fmt.Errorf("%s: %w", req.URL.Host, err)
	}
	if int64(len(data)) > limit {
		return fmt.Errorf("%s: response is larger than %d bytes", req.URL.Host, limit)
	}
	if err := json.Unmarshal(data, v); err != nil {
		return fmt.Errorf("%s: %w", req.URL.Host, err)
	}
	return nil
}

// The cache is an optimisation: a read or write problem only costs a download.

func readCache(name string, v any) {
	dir, err := os.UserCacheDir()
	if err != nil {
		return
	}
	f, err := os.Open(filepath.Join(dir, "wardori", name))
	if err != nil {
		return
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxCache))
	if err == nil && json.Valid(data) {
		_ = json.Unmarshal(data, v)
	}
}

func writeCache(name string, v any) {
	dir, err := os.UserCacheDir()
	if err != nil {
		return
	}
	dir = filepath.Join(dir, "wardori")
	if os.MkdirAll(dir, 0o700) != nil {
		return
	}
	data, err := json.Marshal(v)
	if err != nil {
		return
	}
	tmp, err := os.CreateTemp(dir, name+".*.tmp")
	if err != nil {
		return
	}
	defer os.Remove(tmp.Name()) // fails after the rename, as intended
	_, err = tmp.Write(data)
	if err = errors.Join(err, tmp.Close()); err == nil {
		_ = os.Rename(tmp.Name(), filepath.Join(dir, name))
	}
}
