class Askedby < Formula
  desc "Shows which process caused a macOS permission prompt and what Allow would mean"
  homepage "https://github.com/lolpopach/askedby"
  version "0.1.0"
  url "https://github.com/lolpopach/askedby/releases/download/v#{version}/askedby-#{version}-macos-universal.tar.gz"
  sha256 "2a61e5ad0e535fd26710374d1562e8e2dda324135f9a2e07e9dc98f282e16e48"
  license "MIT"

  depends_on macos: :ventura

  def install
    bin.install "askedby"
  end

  def caveats
    <<~EOS
      To record permission prompts in the background, so that they can be explained later:
        askedby on
      Before you uninstall:
        askedby off --delete-history
    EOS
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/askedby --version")
    assert_match "Documents folder", shell_output("#{bin}/askedby permissions")
  end
end
