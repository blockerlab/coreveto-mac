cask "coreguard" do
  version "1.11.0"
  sha256 :no_check # Updated automatically per tagged GitLab release in SHA256SUMS.txt

  url "https://gitlab.com/blockerlab/coreguard-mac/-/releases/v#{version}/downloads/CoreGuard-macOS.zip"
  name "CoreVeto"
  desc "Tamper-resistant self-control, DNS/PF firewall, keyword filter, and Settings locker (formerly CoreGuard)"
  homepage "https://blockerlab.com"

  depends_on macos: ">= :sonoma"

  app "CoreGuardApp.app"

  postflight do
    system_command "/usr/bin/xattr",
                   args: ["-dr", "com.apple.quarantine", "#{appdir}/CoreGuardApp.app"],
                   sudo: false
  end

  caveats <<~EOS
    CoreVeto (formerly CoreGuard) is open-source software signed with Hardened
    Runtime + Ed25519 release manifest verification (no paid Apple Developer ID).
    If installing via Homebrew without --no-quarantine, postflight clears
    quarantine automatically; or install/upgrade directly with:
      curl -fsSL https://gitlab.com/blockerlab/coreguard-mac/-/raw/main/scripts/install-from-gitlab.sh | bash

    On first launch, enable OS Protection inside CoreVeto to provision a local
    per-machine signing identity so future in-app updates never reset Accessibility,
    Full Disk Access, or App Management permissions.
  EOS
end
