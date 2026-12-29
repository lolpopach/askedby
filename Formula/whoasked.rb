class Whoasked < Formula
  desc "Shows which process caused a macOS permission prompt and what Allow would mean"
  homepage "https://github.com/lolpopach/whoasked"
  version "0.1.0"
  url "https://github.com/lolpopach/whoasked/releases/download/v#{version}/whoasked-#{version}-macos-universal.tar.gz"
  sha256 "de8a6cbc4ca556c97ca94aba8767291f92da7514e0797f8811656fd592993dc1"
  license "MIT"

  depends_on macos: :ventura

  def install
    bin.install "whoasked"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/whoasked --version")
    assert_match "Documents folder", shell_output("#{bin}/whoasked permissions")
  end
end
