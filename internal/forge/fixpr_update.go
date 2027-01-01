package forge

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/Nguyenybin2015/wardori/internal/fix"
)

// What UpdateFixPR did.
const (
	Opened    = "opened"
	Updated   = "updated"
	Unchanged = "unchanged"
	LeftAlone = "left alone"
)

const (
	fixTrailer = "Wardori-Fix: "            // and the hash of the plan, and the tree of the commit
	fixMarker  = "<!-- wardori-fix: %s -->" // in the pull request, with the hash of the plan
)

type FixPR struct {
	URL, Status string
	Reason      string // why the pull request was left alone
}

// UpdateFixPR keeps one pull request per base branch up to date with p. It
// replaces only its own commit: a branch that somebody else has changed is left
// alone, and a pull request that somebody has closed is not opened again for
// the same upgrades. Each directory of a repository has its own.
func UpdateFixPR(ctx context.Context, dir, base, token string, p fix.Plan, body string) (FixPR, error) {
	return UpdateVerifiedFixPR(ctx, dir, base, token, p, body, FixGateOptions{})
}

// UpdateVerifiedFixPR keeps one pull request per base branch up to date with p,
// enforcing Gate 4 verification before every push and PR create/update.
func UpdateVerifiedFixPR(ctx context.Context, dir, base, token string, p fix.Plan, body string, gate FixGateOptions) (FixPR, error) {
	sub, err := (&git{dir: dir}).run(ctx, "rev-parse", "--show-prefix")
	if err != nil {
		return FixPR{}, err
	}
	if sub == "" {
		return updateVerifiedFixPR(ctx, dir, base, token, p, body, New, gate)
	}
	return updateVerifiedFixPR(ctx, dir, base, token, p, body, New, gate, sub)
}

func updateFixPR(ctx context.Context, dir, base, token string, p fix.Plan, body string, newClient func(Repo, string) (*Client, error), sub ...string) (FixPR, error) {
	return updateVerifiedFixPR(ctx, dir, base, token, p, body, newClient, FixGateOptions{}, sub...)
}

func updateVerifiedFixPR(ctx context.Context, dir, base, token string, p fix.Plan, body string, newClient func(Repo, string) (*Client, error), gate FixGateOptions, sub ...string) (FixPR, error) {
	r, err := newFixRepo(ctx, dir, base, token, p, newClient, gate)
	if err != nil {
		return FixPR{}, err
	}
	unlock, err := lockRepo(ctx, r.repo)
	if err != nil {
		return FixPR{}, err
	}
	defer unlock()
	branch, plan := updateBranch(base, sub...), planHash(p)
	baseSHA, tip, err := r.heads(ctx, branch)
	if err != nil {
		return FixPR{}, err
	}
	open, last, err := r.client.fixPRs(ctx, branch, base)
	if err != nil {
		return FixPR{}, err
	}
	marker := fmt.Sprintf(fixMarker, plan)
	for _, d := range sub {
		body = "Directory: " + sanitizeText(d) + "\n\n" + body
	}
	body = marker + "\n" + body

	var mine *fixCommit
	if tip != "" {
		if err := r.fetch(ctx, r.baseRef, "refs/heads/"+branch); err != nil {
			return FixPR{}, err
		}
		if mine, err = r.fixCommit(ctx, tip); err != nil {
			return FixPR{}, err
		}
		// Nothing gets lost when all commits were in a pull request that was merged.
		used := open == nil && last != nil && last.merged && last.head == tip
		if mine == nil && !used {
			res := FixPR{Status: LeftAlone, Reason: "somebody else has changed the branch " + branch}
			if open != nil {
				res.URL = open.url
			}
			return res, nil
		}
	}
	if open == nil && last != nil && !last.merged && strings.Contains(last.body, marker) {
		return FixPR{URL: last.url, Status: LeftAlone, Reason: "it was closed, and the upgrades are still the same"}, nil
	}

	if mine != nil && mine.plan == plan && !r.changedSince(ctx, mine, baseSHA) {
		if open != nil && strings.Contains(open.body, marker) {
			return FixPR{URL: open.url, Status: Unchanged}, nil
		}
		// An earlier run pushed the commit and then failed.
		return FixPR{}, unverifiedBranch(branch)
	}

	if open == nil {
		if err := r.checkRateLimit(ctx); err != nil {
			return FixPR{}, err
		}
	}
	title, pushed, evidenceBlock, err := r.push(ctx, baseSHA, branch, tip, p, plan)
	if err != nil && title == "" {
		return FixPR{}, err
	}
	res, prErr := r.publish(ctx, open, PR{Title: title, Body: withEvidence(body, evidenceBlock), Head: branch, Base: base})
	if prErr != nil && open != nil {
		// The edit can have been applied although its answer was lost.
		switch applied, readErr := r.client.hasEvidence(ctx, open.number, evidenceBlock); {
		case readErr != nil:
			// Nothing confirms the new evidence, so the branch goes back.
			prErr = r.restore(ctx, branch, pushed, tip, fmt.Errorf("UNVERIFIED: %w; cannot tell whether the pull request was edited: %w; check %s, as it may show evidence of the commit that is rolled back", prErr, readErr, open.url))
		case applied:
			res, prErr = FixPR{URL: open.url, Status: Updated}, nil
		default:
			prErr = r.restore(ctx, branch, pushed, tip, prErr)
		}
	}
	return res, errors.Join(prErr, err)
}

// hasEvidence reads pull request number and reports whether its description
// holds block.
func (c *Client) hasEvidence(ctx context.Context, number int, block string) (bool, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	var pr struct{ Body, Description *string }
	path := c.repoPath("/pulls/%d", number)
	if c.repo.Provider == GitLab {
		path = c.repoPath("/merge_requests/%d", number)
	}
	if err := c.do(ctx, http.MethodGet, path, nil, nil, &pr); err != nil {
		return false, err
	}
	body := pr.Body
	if c.repo.Provider == GitLab {
		body = pr.Description
	}
	if body == nil {
		return false, errors.New("the answer has no description")
	}
	clean := func(s string) string { return strings.TrimSpace(strings.ReplaceAll(s, "\r\n", "\n")) }
	return strings.Contains(clean(*body), clean(block)), nil
}

// restore puts branch back from pushed to previous after cause kept the pull
// request from being edited: its evidence is about the previous commit.
func (r *fixRepo) restore(ctx context.Context, branch, pushed, previous string, cause error) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	ref := "refs/heads/" + branch
	if _, err := r.git.runNetwork(ctx, "push", "--quiet", "--no-verify", "--force-with-lease="+ref+":"+pushed, "origin", previous+":"+ref); err != nil {
		return fmt.Errorf("%w; could not restore branch %s to %q, so its pull request may show evidence of another commit: delete the branch and run again: %w", cause, branch, previous, err)
	}
	return fmt.Errorf("%w; branch %s was restored to %q", cause, branch, previous)
}

func (r *fixRepo) publish(ctx context.Context, open *existingPR, pr PR) (FixPR, error) {
	if open != nil {
		if err := r.client.editPR(ctx, open.number, pr); err != nil {
			return FixPR{}, err
		}
		return FixPR{URL: open.url, Status: Updated}, nil
	}
	link, err := r.client.postPR(ctx, pr)
	if err != nil {
		return FixPR{}, err
	}
	return FixPR{URL: link, Status: Opened}, nil
}

func updateBranch(base string, sub ...string) string {
	key, _ := json.Marshal(append([]string{base}, sub...))
	return "wardori/fixes-" + shortHash([]string{string(key)})
}

func planHash(p fix.Plan) string { return shortHash(planKeys(p)) }

// fixCommit is a commit made by UpdateFixPR.
type fixCommit struct{ sha, parent, plan, message string }

// fixCommit reads a commit. It returns nil if somebody else made or amended it.
func (r *fixRepo) fixCommit(ctx context.Context, sha string) (*fixCommit, error) {
	raw, err := r.git.run(ctx, "cat-file", "commit", sha)
	if err != nil {
		return nil, err
	}
	header, message, _ := strings.Cut(raw, "\n\n")
	c := &fixCommit{sha: sha, message: message}
	tree, parents := "", 0
	for line := range strings.Lines(header) {
		switch key, value, _ := strings.Cut(strings.TrimSpace(line), " "); key {
		case "tree":
			tree = value
		case "parent":
			c.parent = value
			parents++
		}
	}
	trailer, ok := strings.CutPrefix(message[strings.LastIndexByte(message, '\n')+1:], fixTrailer)
	plan, sum, _ := strings.Cut(trailer, " ")
	if !ok || parents != 1 || sum != tree {
		return nil, nil
	}
	c.plan = plan
	return c, nil
}

// changedSince reports whether the base branch has changed a file that c
// changes, or whether that is unknown.
func (r *fixRepo) changedSince(ctx context.Context, c *fixCommit, baseSHA string) bool {
	files := func(from, to string) ([]string, error) {
		out, err := r.git.run(ctx, "diff-tree", "-r", "-z", "--name-only", "--no-renames", "--no-relative", from, to)
		return strings.Split(strings.TrimSuffix(out, "\x00"), "\x00"), err
	}
	fixed, err := files(c.parent, c.sha)
	if err != nil {
		return true
	}
	changed, err := files(c.parent, baseSHA)
	return err != nil || slices.ContainsFunc(fixed, func(f string) bool { return slices.Contains(changed, f) })
}

type existingPR struct {
	number       int
	url, body    string
	head         string // the last commit
	open, merged bool
}

// fixPRs returns the open pull request from head to base and the newest one,
// each nil if there is none. Pull requests from forks do not count.
func (c *Client) fixPRs(ctx context.Context, head, base string) (open, last *existingPR, err error) {
	var all []existingPR
	if c.repo.Provider == GitHub {
		var prs []struct {
			Number   int
			State    string
			Body     string
			HTMLURL  string `json:"html_url"`
			MergedAt string `json:"merged_at"`
			Head     struct {
				Ref  string
				SHA  string
				Repo *struct {
					FullName string `json:"full_name"`
				}
			}
			Base struct{ Ref string }
		}
		q := url.Values{"state": {"all"}, "head": {c.repo.Owner + ":" + head}, "base": {base}, "sort": {"created"}, "direction": {"desc"}, "per_page": {fmt.Sprint(pageSize)}}
		if err := c.do(ctx, http.MethodGet, c.repoPath("/pulls"), q, nil, &prs); err != nil {
			return nil, nil, err
		}
		for _, pr := range prs {
			if pr.Head.Ref == head && pr.Base.Ref == base && (pr.Head.Repo == nil || pr.Head.Repo.FullName == "" ||
				strings.EqualFold(pr.Head.Repo.FullName, c.repo.Owner+"/"+c.repo.Name)) {
				all = append(all, existingPR{pr.Number, pr.HTMLURL, pr.Body, pr.Head.SHA, pr.State == "open", pr.MergedAt != ""})
			}
		}
	} else {
		var mrs []struct {
			IID         int
			State       string
			Description string
			SHA         string
			WebURL      string `json:"web_url"`
			Branch      string `json:"source_branch"`
			Target      string `json:"target_branch"`
			From        int64  `json:"source_project_id"`
			To          int64  `json:"target_project_id"`
		}
		q := url.Values{"state": {"all"}, "source_branch": {head}, "target_branch": {base}, "order_by": {"created_at"}, "sort": {"desc"}, "per_page": {fmt.Sprint(pageSize)}}
		if err := c.do(ctx, http.MethodGet, c.repoPath("/merge_requests"), q, nil, &mrs); err != nil {
			return nil, nil, err
		}
		for _, mr := range mrs {
			if mr.Branch == head && mr.Target == base && mr.From == mr.To {
				all = append(all, existingPR{mr.IID, mr.WebURL, mr.Description, mr.SHA, mr.State == "opened", mr.State == "merged"})
			}
		}
	}
	for i := range all {
		if all[i].open {
			open = cmp.Or(open, &all[i])
		}
	}
	if len(all) > 0 {
		last = &all[0]
	}
	return open, last, nil
}

func (c *Client) editPR(ctx context.Context, number int, pr PR) error {
	body, err := c.fit(pr.Body)
	if err != nil {
		return err
	}
	if c.repo.Provider == GitHub {
		return c.do(ctx, http.MethodPatch, c.repoPath("/pulls/%d", number), nil, map[string]any{"title": pr.Title, "body": body}, nil)
	}
	return c.do(ctx, http.MethodPut, c.repoPath("/merge_requests/%d", number), nil, map[string]any{"title": pr.Title, "description": body}, nil)
}
