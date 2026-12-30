# Release checklist

For the maintainer. Pushing a `vX.Y.Z` tag runs `.github/workflows/release.yml`, which smoke-tests the
container image, pushes it to `ghcr.io/nguyenybin2015/wardori` for linux/amd64 and linux/arm64, signs it with
Cosign and attests its provenance, then builds the release archives and the SBOMs, attests them and publishes the release. The steps below are manual and
cannot be automated from the workflow.

## Before tagging

- [ ] CI is green on the commit being tagged, and `CHANGELOG.md` has a section for this version.
- [ ] Tag once, with the real version. Do not push a trial tag such as a draft `v0.2.0` to test the workflow:
      it publishes a release, an image, a signature and attestations that cannot be unpublished cleanly, and
      it dirties the release history. Test workflow changes in a pull request instead.

## After the tag workflow finishes

- [ ] **First release only: make the ghcr.io package public.** GitHub creates a new package as private even
      when the repository is public, so `docker pull` fails with `denied` for everyone else. Go to the
      package page (`ghcr.io/nguyenybin2015/wardori`, under Packages on the profile), open Package settings,
      check the package is linked to the `wardori` repository, and change the visibility to Public. This is
      needed once; later releases keep the setting.
- [ ] Check the image pulls without signing in, for example from a machine or container with no GitHub
      credentials: `docker pull ghcr.io/nguyenybin2015/wardori:vX.Y.Z`.
- [ ] Verify the signature and provenance the way users are told to in
      [Install the command line](install.md#verify-a-download).
- [ ] **Publish the GitHub Action to the Marketplace.** `action.yml` is already in the repository root, but
      listing it is a manual step when creating or editing the release on GitHub: tick "Publish this Action
      to the GitHub Marketplace" and pick the categories. It cannot be done from the workflow.
- [ ] **Homebrew tap (separate repository, not part of the release workflow).** Create
      `Nguyenybin2015/homebrew-tap` with a `Formula/wardori.rb` that downloads the release archive for the
      user's platform and checks it against `checksums.txt`, then update the version and checksums in the
      formula for each release. Until that repository exists, do not document `brew install` anywhere.

## Notes

- Each platform's image is built on its own runner, not under QEMU: the arm64 build hung there and 0.3.0 and
  0.4.0 have no image. CI builds both platforms on every push, so a broken image shows up before tagging.
- The GitHub release is published only after the image is signed, so a failed image job means no release yet.
- If a job fails for a passing reason, re-run the failed job from the same tag. If the workflow itself needs a
  fix, release a new patch version. Do not move the tag.
