package admit

import (
	"regexp"
	"strings"

	"golang.org/x/mod/module"
)

// Everything a caller reads is built from the enums here. The only strings that
// come from outside are a name and a version that match these patterns, and no
// string of a registry at all.

var (
	npmRE     = regexp.MustCompile(`^(@[A-Za-z0-9~-][A-Za-z0-9._~-]*/)?[A-Za-z0-9~][A-Za-z0-9._~-]*$`)
	pypiRE    = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$`)
	cargoRE   = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,63}$`)
	versionRE = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+_!-]{0,127}$`)
)

const maxName = 214

func validName(e Ecosystem, name string) bool {
	if len(name) > maxName {
		return false
	}
	switch e {
	case NPM:
		return npmRE.MatchString(name)
	case PyPI:
		return pypiRE.MatchString(name)
	case Cargo:
		return cargoRE.MatchString(name)
	}
	return module.CheckPath(name) == nil
}

var reasonText = map[Reason]string{
	ReasonTimeout:        "the registry did not answer in time",
	ReasonRegistry:       "the registry could not be read",
	ReasonInvalidReply:   "the registry sent a reply that could not be understood",
	ReasonTooLarge:       "the reply of the registry is too large",
	ReasonOfflineMiss:    "offline and not in the cache",
	ReasonNameInvalid:    "this is not a valid package name",
	ReasonVersionInvalid: "this is not one exact version",
}

var signalText = map[SignalID]string{
	SigNotFound:      "the registry has no such package or version; the name may be invented",
	SigPlaceholder:   "the registry replaced it with a security placeholder",
	SigYoung:         "first published recently",
	SigLowDownloads:  "few downloads",
	SigCombosquat:    "the name imitates a popular package",
	SigNoProvenance:  "no build provenance or no wheel",
	SigInstallScript: "runs a script when installed",
	SigDenied:        "denied by policy",
	SigAllowed:       "allowed by policy",
	SigPopular:       "a widely used package",
}

var verdictText = map[Verdict]string{
	Allow:   "May be installed",
	Warn:    "Check before installing",
	Block:   "Do not install",
	Unknown: "Could not be checked; do not install until it can",
}

func message(d Decision) string {
	var why []string
	if d.Reason != "" {
		why = append(why, reasonText[d.Reason])
	}
	for _, s := range d.Signals {
		why = append(why, signalText[s.ID])
	}
	if len(why) == 0 {
		return verdictText[d.Verdict] + "."
	}
	return verdictText[d.Verdict] + ": " + strings.Join(why, "; ") + "."
}
