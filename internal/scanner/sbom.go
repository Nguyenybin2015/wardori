package scanner

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/Nguyenybin2015/wardori/internal/tools"
)

// SBOM writes a software bill of materials as cyclonedx-json or spdx-json.
func SBOM(ctx context.Context, target, targetType, format string, w io.Writer) error {
	if format != "cyclonedx-json" && format != "spdx-json" {
		return fmt.Errorf("unknown SBOM format %q: use cyclonedx-json or spdx-json", format)
	}
	target, err := checkTarget(target, targetType)
	if err != nil {
		return err
	}
	bin, _, err := tools.Find("syft")
	if err != nil {
		return err
	}
	j, err := newJob(bin, Options{Target: target, TargetType: targetType})
	if err != nil {
		return err
	}
	defer j.close()

	args := []string{"scan", "--output=" + format}
	if targetType == TargetDirectory {
		args = append(args, "--source-name="+filepath.Base(target), "--", "dir:"+target)
	} else {
		args = append(append(args, anchoreSources(false)...), "--", target)
	}
	out, err := j.exec(ctx, []string{"SYFT_CHECK_FOR_APP_UPDATE=false"}, args...)
	if err != nil {
		return err
	}
	if out.code != 0 {
		return fmt.Errorf("syft: %w", j.failExit(out))
	}
	f, err := os.Open(out.stdout)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = io.Copy(w, f)
	return err
}
