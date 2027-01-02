package admit

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"
)

// facts is all that is taken from a registry. Descriptions, readmes, authors and
// other free text are not decoded anywhere: an agent reads the result, and a
// package author must not be able to talk to it.
type facts struct {
	Exists         bool      `json:"exists"`
	Placeholder    bool      `json:"placeholder,omitempty"`
	FirstPublished time.Time `json:"firstPublished,omitzero"`
	// A nil field means the registry does not tell.
	WeeklyDownloads *int64 `json:"weeklyDownloads,omitempty"`
	SdistOnly       *bool  `json:"sdistOnly,omitempty"`
	Attested        *bool  `json:"attested,omitempty"`
	InstallScript   *bool  `json:"installScript,omitempty"`
}

// lookupError carries only a code: errors of HTTP and JSON libraries can quote
// what the server sent.
type lookupError Reason

func (e lookupError) Error() string { return string(e) }

var client = &http.Client{
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) > 3 || req.URL.Host != via[0].URL.Host {
			return errors.New("redirect to another host")
		}
		return nil
	},
}

func lookup(ctx context.Context, e Ecosystem, name, version string) (facts, error) {
	switch e {
	case NPM:
		return lookupNPM(ctx, name, version)
	case PyPI:
		return lookupPyPI(ctx, normalize(PyPI, name), version)
	case Cargo:
		return lookupCrate(ctx, name, version)
	}
	return lookupGo(ctx, name, version)
}

// get returns the body of address, and false if the registry has nothing there.
func get(ctx context.Context, address string) ([]byte, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, false, lookupError(ReasonRegistry)
	}
	req.Header.Set("User-Agent", "wardori")
	resp, err := client.Do(req)
	if err != nil {
		return nil, false, transportError(err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound, http.StatusGone:
		return nil, false, nil
	default:
		return nil, false, lookupError(ReasonRegistry)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, false, transportError(err)
	}
	if int64(len(data)) > maxBody {
		return nil, false, lookupError(ReasonTooLarge)
	}
	return data, true, nil
}

func transportError(err error) error {
	var timeout net.Error
	if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &timeout) && timeout.Timeout() {
		return lookupError(ReasonTimeout)
	}
	return lookupError(ReasonRegistry)
}

func getJSON(ctx context.Context, address string, v any) (bool, error) {
	data, found, err := get(ctx, address)
	if err != nil || !found {
		return false, err
	}
	if json.Unmarshal(data, v) != nil {
		return false, lookupError(ReasonInvalidReply)
	}
	return true, nil
}

// present records that a field is there without keeping its value.
type present bool

func (p *present) UnmarshalJSON(b []byte) error {
	*p = string(b) != "null"
	return nil
}

func lookupNPM(ctx context.Context, name, version string) (facts, error) {
	var doc struct {
		Time struct {
			Created     time.Time `json:"created"`
			Unpublished present   `json:"unpublished"`
		} `json:"time"`
		DistTags map[string]string `json:"dist-tags"`
		Versions map[string]struct {
			Scripts struct {
				Preinstall  present `json:"preinstall"`
				Install     present `json:"install"`
				Postinstall present `json:"postinstall"`
			} `json:"scripts"`
			Dist struct {
				Attestations present `json:"attestations"`
			} `json:"dist"`
		} `json:"versions"`
	}
	var downloads struct {
		Downloads *int64 `json:"downloads"`
	}
	counted := make(chan error, 1)
	go func() {
		_, err := getJSON(ctx, NPMDownloadsURL+"/"+name, &downloads)
		counted <- err
	}()
	found, err := getJSON(ctx, NPMURL+"/"+name, &doc)
	countErr := <-counted
	if err != nil || !found {
		return facts{}, err
	}
	if len(doc.Versions) == 0 {
		if doc.Time.Unpublished {
			return facts{}, nil
		}
		return facts{}, lookupError(ReasonInvalidReply)
	}
	latest := doc.DistTags["latest"]
	placeholder := strings.HasSuffix(latest, "-security")
	if version == "" {
		version = latest
	} else if tagged, ok := doc.DistTags[version]; ok {
		version = tagged
	}
	v, ok := doc.Versions[version]
	if !ok {
		return facts{}, nil
	}
	if countErr != nil {
		return facts{}, countErr
	}
	script := bool(v.Scripts.Preinstall || v.Scripts.Install || v.Scripts.Postinstall)
	attested := bool(v.Dist.Attestations)
	return facts{
		Exists: true, Placeholder: placeholder, FirstPublished: doc.Time.Created,
		WeeklyDownloads: downloads.Downloads, InstallScript: &script, Attested: &attested,
	}, nil
}

type pypiFile struct {
	Type     string    `json:"packagetype"`
	Filename string    `json:"filename"` // only used to ask for its attestation
	Uploaded time.Time `json:"upload_time_iso_8601"`
}

func lookupPyPI(ctx context.Context, name, version string) (facts, error) {
	var doc struct {
		Info struct {
			Version string `json:"version"`
		} `json:"info"`
		Releases map[string][]pypiFile `json:"releases"`
	}
	found, err := getJSON(ctx, PyPIURL+"/pypi/"+name+"/json", &doc)
	if err != nil || !found {
		return facts{}, err
	}
	if doc.Releases == nil {
		return facts{}, lookupError(ReasonInvalidReply)
	}
	if version == "" {
		// A release may have lost all its files; pip then takes another one.
		version = doc.Info.Version
		if len(doc.Releases[version]) == 0 {
			var newest time.Time
			for v, files := range doc.Releases {
				if len(files) > 0 && files[0].Uploaded.After(newest) {
					version, newest = v, files[0].Uploaded
				}
			}
		}
	}
	files, ok := doc.Releases[version]
	for v, f := range doc.Releases {
		if !ok && trimZeros(v) == trimZeros(version) {
			version, files, ok = v, f, true
		}
	}
	if len(files) == 0 {
		return facts{}, nil // no such version, or nothing to install
	}
	if !versionRE.MatchString(version) {
		return facts{}, lookupError(ReasonInvalidReply)
	}
	f := facts{Exists: true}
	for _, release := range doc.Releases {
		for _, file := range release {
			if !file.Uploaded.IsZero() && (f.FirstPublished.IsZero() || file.Uploaded.Before(f.FirstPublished)) {
				f.FirstPublished = file.Uploaded
			}
		}
	}
	wheel := slices.IndexFunc(files, func(x pypiFile) bool { return x.Type == "bdist_wheel" })
	sdistOnly := wheel < 0
	file := files[max(wheel, 0)].Filename
	// PEP 740: the attestation of a file, if its publisher made one.
	_, attested, err := get(ctx, PyPIURL+"/integrity/"+name+"/"+version+"/"+url.PathEscape(file)+"/provenance")
	if err != nil {
		return facts{}, err
	}
	f.SdistOnly, f.Attested = &sdistOnly, &attested
	return f, nil
}

func trimZeros(v string) string {
	for strings.HasSuffix(v, ".0") {
		v = strings.TrimSuffix(v, ".0")
	}
	return v
}

func lookupCrate(ctx context.Context, name, version string) (facts, error) {
	var doc struct {
		Crate struct {
			Created time.Time `json:"created_at"`
			Recent  *int64    `json:"recent_downloads"` // 90 days
		} `json:"crate"`
		Versions []struct {
			Num string `json:"num"`
		} `json:"versions"`
	}
	found, err := getJSON(ctx, CratesURL+"/api/v1/crates/"+name, &doc)
	if err != nil || !found {
		return facts{}, err
	}
	if doc.Crate.Created.IsZero() {
		return facts{}, lookupError(ReasonInvalidReply)
	}
	if version != "" && !slices.ContainsFunc(doc.Versions, func(v struct {
		Num string `json:"num"`
	}) bool {
		return v.Num == version
	}) {
		return facts{}, nil
	}
	f := facts{Exists: true, FirstPublished: doc.Crate.Created}
	if n := doc.Crate.Recent; n != nil {
		weekly := *n / 13
		f.WeeklyDownloads = &weekly
	}
	return f, nil
}

// lookupGo asks the module proxy. `go get` takes package paths too, so a path
// inside a module counts as the module.
func lookupGo(ctx context.Context, path, version string) (facts, error) {
	shortest := 2
	if host, _, _ := strings.Cut(path, "/"); host == "github.com" || host == "gitlab.com" || host == "bitbucket.org" {
		shortest = 3
	}
	for parts := strings.Split(path, "/"); len(parts) >= shortest; parts = parts[:len(parts)-1] {
		escaped, err := module.EscapePath(strings.Join(parts, "/"))
		if err != nil {
			continue
		}
		f, err := lookupModule(ctx, GoProxyURL+"/"+escaped, version)
		if err != nil || f.Exists {
			return f, err
		}
	}
	return facts{}, nil
}

func lookupModule(ctx context.Context, base, version string) (facts, error) {
	var info struct {
		Time time.Time `json:"Time"`
	}
	list, found, err := get(ctx, base+"/@v/list")
	if err != nil || !found {
		return facts{}, err
	}
	versions := slices.DeleteFunc(strings.Fields(string(list)), func(v string) bool { return !semver.IsValid(v) })
	if len(versions) == 0 { // untagged: only commits
		if found, err = getJSON(ctx, base+"/@latest", &info); err != nil || !found {
			return facts{}, err
		}
	}
	if version != "" {
		escaped, err := module.EscapeVersion(version)
		if err != nil {
			return facts{}, nil
		}
		if found, err = getJSON(ctx, base+"/@v/"+escaped+".info", &info); err != nil || !found {
			return facts{}, err
		}
	}
	f := facts{Exists: true}
	if len(versions) > 0 {
		semver.Sort(versions)
		escaped, err := module.EscapeVersion(versions[0])
		if err != nil {
			return facts{}, lookupError(ReasonInvalidReply)
		}
		if found, err = getJSON(ctx, base+"/@v/"+escaped+".info", &info); err != nil {
			return facts{}, err
		}
		if found {
			f.FirstPublished = info.Time
		}
	}
	return f, nil
}
