class Prism < Formula
  desc "Zero-dependency local-first universal security, binary & archive scanner in Rust"
  homepage "https://github.com/cokovali10-sketch/PRISM"
  version "27.0.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/cokovali10-sketch/PRISM/releases/download/v27.0.0/prism-macos-arm64"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/cokovali10-sketch/PRISM/releases/download/v27.0.0/prism-linux-x86_64"
    end
  end

  def install
    bin.install Dir["prism-*"].first => "prism"
  end

  test do
    assert_match "prism", shell_output("#{bin}/prism version")
  end
end
