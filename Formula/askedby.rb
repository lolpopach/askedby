class Askedby < Formula
  desc "Shows which process caused a macOS permission prompt and what Allow would mean"
  homepage "https://github.com/lolpopach/askedby"
  version "0.1.0"
  url "https://github.com/lolpopach/askedby/releases/download/v#{version}/askedby-#{version}-macos-universal.tar.gz"
  sha256 "a220c8fa96984eb7a89754a2bd36068dd252bb5753f0176565dfeb4a50a1f96a"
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
