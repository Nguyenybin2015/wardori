# Release checklist

For the maintainer. Pushing a `vX.Y.Z` tag runs `.github/workflows/release.yml`, which builds the release
archives, attests them, smoke-tests the container image, pushes it to `ghcr.io/nguyenybin2015/wardori` for
linux/amd64 and linux/arm64, signs it with Cosign and attests its provenance. The steps below are manual and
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

- The arm64 image is built under QEMU and the Dockerfile installs the scanners, so that part of the workflow
  is slow. That is expected; a timeout there is not by itself a broken release.
- If the image job fails after the archives were released (or the other way round), fix the cause and re-run
  the failed job from the same tag. Do not move the tag.
