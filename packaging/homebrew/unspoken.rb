class Unspoken < Formula
  desc "Your AI agents get access, not secrets"
  homepage "{{REPO_URL}}"
  version "{{VERSION}}"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "{{BASE_URL}}/unspoken-{{VERSION}}-osx-arm64.tar.gz"
      sha256 "{{SHA_OSX_ARM64}}"
    end
    on_intel do
      url "{{BASE_URL}}/unspoken-{{VERSION}}-osx-x64.tar.gz"
      sha256 "{{SHA_OSX_X64}}"
    end
  end

  on_linux do
    on_arm do
      url "{{BASE_URL}}/unspoken-{{VERSION}}-linux-arm64.tar.gz"
      sha256 "{{SHA_LINUX_ARM64}}"
    end
    on_intel do
      url "{{BASE_URL}}/unspoken-{{VERSION}}-linux-x64.tar.gz"
      sha256 "{{SHA_LINUX_X64}}"
    end
  end

  def install
    bin.install "unspoken"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/unspoken version")
  end
end
