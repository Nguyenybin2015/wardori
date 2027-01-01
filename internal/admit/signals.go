package admit

// Weights and thresholds are in hundredths, so that sums are exact.
const (
	blockAt = 70
	warnAt  = 40

	wNotFound      = 90
	wPlaceholder   = 90
	wCombosquat    = 50
	wSquatAndNew   = 30 // added to a lookalike that is also young or unused
	wYoung         = 30
	wLowDownloads  = 25 // unused and unattested is worth a warning
	wNoProvenance  = 15
	wInstallScript = 10
)

type scored struct {
	Signal
	points int
}

// signals turns the facts about a package into weighted signals.
func signals(req Request, name string, f facts) []scored {
	var out []scored
	add := func(id SignalID, points int, e Evidence) {
		out = append(out, scored{Signal{ID: id, Evidence: e}, points})
	}
	young, unused := false, false
	switch {
	case !f.Exists:
		add(SigNotFound, wNotFound, Evidence{})
	case f.Placeholder:
		add(SigPlaceholder, wPlaceholder, Evidence{})
	default:
		if !f.FirstPublished.IsZero() {
			age := int(now().Sub(f.FirstPublished).Hours() / 24)
			if young = age < req.Policy.MinAgeDays; young {
				add(SigYoung, wYoung, Evidence{AgeDays: &age})
			}
		}
		if n := f.WeeklyDownloads; n != nil {
			if unused = *n < req.Policy.MinWeeklyDownloads; unused {
				add(SigLowDownloads, wLowDownloads, Evidence{WeeklyDownloads: n})
			}
		}
		if (f.SdistOnly != nil && *f.SdistOnly) || (f.Attested != nil && !*f.Attested) {
			add(SigNoProvenance, wNoProvenance, Evidence{SdistOnly: f.SdistOnly, HasAttestation: f.Attested})
		}
		if f.InstallScript != nil && *f.InstallScript {
			add(SigInstallScript, wInstallScript, Evidence{HasInstallScript: f.InstallScript})
		}
	}
	if m, ok := combosquat(req.Ecosystem, name); ok {
		points := wCombosquat
		if young || unused {
			points += wSquatAndNew
		}
		e := Evidence{SimilarTo: m.to, Kind: m.kind}
		if m.distance > 0 {
			e.Distance = &m.distance
		}
		add(SigCombosquat, points, e)
	}
	return out
}

func finish(d Decision, req Request, s []scored) Decision {
	total := 0
	for _, x := range s {
		x.Weight = float64(x.points) / 100
		d.Signals = append(d.Signals, x.Signal)
		total += x.points
	}
	total = min(total, 100)
	d.Score = float64(total) / 100
	switch {
	case total >= blockAt:
		d.Verdict = Block
	case total >= warnAt:
		d.Verdict = Warn
		if req.Strict || req.Policy.Strict {
			d.Verdict = Block
		}
	default:
		d.Verdict = Allow
	}
	d.Message = message(d)
	return d
}
