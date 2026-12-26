# Homebrew Tap setup

To publish `brew install Nguyenybin2015/tap/wardori`:

1. Create a public GitHub repository named `Nguyenybin2015/homebrew-tap`.
2. Copy `packaging/homebrew/wardori.rb` to `Formula/wardori.rb` in that repository.
3. Fill in the four SHA-256 values from `checksums.txt` on the matching GitHub Release (for `darwin_arm64`, `darwin_amd64`, `linux_arm64`, `linux_amd64`).

Users can then install and update Wardori on macOS and Linux with:

```bash
brew tap Nguyenybin2015/tap
brew install wardori
wardori tools install
```
