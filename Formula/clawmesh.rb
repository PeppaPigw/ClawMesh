class Clawmesh < Formula
  desc "Security-first browser control mesh for personal devices only"
  homepage "https://github.com/PeppaPigw/ClawMesh"
  url "https://github.com/PeppaPigw/ClawMesh/archive/refs/tags/v0.1.0.tar.gz"
  sha256 "TODO_REPLACE_WITH_TARBALL_SHA256"
  license "MIT"

  depends_on "rust" => :build

  def install
    system "cargo", "install", *std_cargo_args(path: "crates/worker")
  end

  test do
    assert_match "clawmesh-worker", shell_output("#{bin}/clawmesh-worker --version")
  end
end
