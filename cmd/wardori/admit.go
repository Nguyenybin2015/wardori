package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/Nguyenybin2015/wardori/internal/admit"
	"github.com/Nguyenybin2015/wardori/internal/policy"
)

const maxAdmitPackages = 20

// errAdmitUnknown ends with exit status 2, like any job that could not be done.
var errAdmitUnknown = errors.New("admit: some packages could not be checked")

type admitResult struct {
	Overall   admit.Verdict    `json:"overall"`
	ExitCode  int              `json:"exitCode"`
	Decisions []admit.Decision `json:"decisions"`
}

func runAdmitCheck(ctx context.Context, req admit.Request) (admitResult, error) {
	ds, err := admit.Admit(ctx, req)
	if err != nil {
		return admitResult{}, err
	}
	r := admitResult{Overall: admit.Overall(ds), Decisions: ds}
	switch r.Overall {
	case admit.Block:
		r.ExitCode = exitViolations
	case admit.Unknown:
		r.ExitCode = exitError
	}
	return r, nil
}

// admitPolicy reads the admit section of the policy in dir, or of a commit.
func admitPolicy(ctx context.Context, dir, ref string) (policy.Admit, error) {
	if ref != "" {
		tmp, cleanup, err := policyAt(ctx, dir, ref)
		if err != nil {
			return policy.Admit{}, err
		}
		defer cleanup()
		dir = tmp
	}
	p, err := policy.Load(dir)
	if err != nil {
		return policy.Admit{}, err
	}
	return p.Admit, nil
}

func admitCmd() *cobra.Command {
	var eco, format, policyRef string
	var req admit.Request
	c := &cobra.Command{
		Use:   "admit --eco npm|pypi|go|cargo package[@version]...",
		Short: "Check packages before installing them",
		Long: "Check packages before they are installed: names that no registry has (often invented by AI\n" +
			"agents), lookalikes of popular packages, very new or unused ones and install scripts.\n\n" +
			"Only package names and versions are sent to the registries. Nothing is installed.\n" +
			"Exit status: 0 allowed (with or without warnings), 1 at least one is blocked,\n" +
			"2 none is blocked but not every package could be checked.",
		Args: cobra.MinimumNArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			if format != "table" && format != "json" {
				return fmt.Errorf("--format: use table or json")
			}
			req.Ecosystem = admit.Ecosystem(eco)
			for _, a := range args {
				req.Packages = append(req.Packages, admit.ParseSpec(a))
			}
			var err error
			if req.Policy, err = admitPolicy(c.Context(), ".", policyRef); err != nil {
				return err
			}
			r, err := runAdmitCheck(c.Context(), req)
			if err != nil {
				return err
			}
			if format == "json" {
				enc := json.NewEncoder(c.OutOrStdout())
				enc.SetIndent("", "  ")
				err = enc.Encode(r)
			} else {
				err = writeAdmitTable(c.OutOrStdout(), r)
			}
			switch {
			case err != nil:
				return err
			case r.Overall == admit.Block:
				return errViolations
			case r.Overall == admit.Unknown:
				return errAdmitUnknown
			}
			return nil
		},
	}
	f := c.Flags()
	f.StringVar(&eco, "eco", "", "ecosystem: npm, pypi, go or cargo (required)")
	f.StringVar(&format, "format", "table", "output: table or json")
	f.StringVar(&policyRef, "policy-ref", "", "read "+policy.FileName+" from this git commit instead of the working tree")
	f.BoolVar(&req.Strict, "strict", false, "block what would only be warned about")
	f.BoolVar(&req.Offline, "offline", false, "use only the cache; anything else is UNKNOWN")
	f.BoolVar(&req.NoCache, "no-cache", false, "neither read nor write the cache")
	_ = c.MarkFlagRequired("eco")
	return c
}

func writeAdmitTable(w io.Writer, r admitResult) error {
	t := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(t, "VERDICT\tPACKAGE\tSCORE\tWHY")
	for _, d := range r.Decisions {
		name := d.Name
		switch {
		case name == "":
			name = "(invalid name)"
		case d.Version != "":
			name += "@" + d.Version
		}
		var codes []string
		if d.Reason != "" {
			codes = append(codes, string(d.Reason))
		}
		for _, s := range d.Signals {
			code := string(s.ID)
			if s.Evidence.SimilarTo != "" {
				code += " of " + s.Evidence.SimilarTo
			}
			codes = append(codes, code)
		}
		fmt.Fprintf(t, "%s\t%s\t%.2f\t%s\n", d.Verdict, name, d.Score, strings.Join(codes, ", "))
	}
	return t.Flush()
}

// handleMCPAdmit answers with fixed words and typed facts only. Errors never
// quote the arguments or what a server sent.
func handleMCPAdmit(ctx context.Context, raw json.RawMessage) (any, error) {
	var in struct {
		Ecosystem admit.Ecosystem `json:"ecosystem"`
		Packages  []admit.Spec    `json:"packages"`
		Strict    bool            `json:"strict"`
		Offline   bool            `json:"offline"`
	}
	if json.Unmarshal(raw, &in) != nil {
		return nil, errors.New("invalid arguments")
	}
	if len(in.Packages) == 0 || len(in.Packages) > maxAdmitPackages {
		return nil, fmt.Errorf("packages: give 1 to %d", maxAdmitPackages)
	}
	// An agent can edit the working tree, so only a committed policy counts.
	var pol policy.Admit
	if git(ctx, ".", "rev-parse", "--verify", "--quiet", "HEAD") != "" {
		var err error
		if pol, err = admitPolicy(ctx, ".", "HEAD"); err != nil {
			return nil, errors.New("the committed " + policy.FileName + " could not be read")
		}
	}
	return runAdmitCheck(ctx, admit.Request{
		Ecosystem: in.Ecosystem, Packages: in.Packages, Strict: in.Strict, Offline: in.Offline, Policy: pol,
	})
}
