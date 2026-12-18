# Copyright AGNTCY Contributors (https://github.com/agntcy)
# SPDX-License-Identifier: Apache-2.0

class Shadictl < Formula
  desc "Command-line interface for SHADI policy, secrets, memory, and sandboxing."
  homepage "https://github.com/agntcy/shadi"
  version "0.6.1"
  license "Apache-2.0"
  head "https://github.com/agntcy/shadi.git", branch: "main"

  on_macos do
    on_arm do
      url "https://github.com/agntcy/shadi/releases/download/agntcy-shadi-cli-v0.6.1/shadictl-v0.6.1-aarch64-apple-darwin.tar.gz"
      sha256 "244aa3d9f4b9ba4f2d9ec7d855eb4f408163d857f3df58e84c7b2423a8936c0e"
    end

    on_intel do
      url "https://github.com/agntcy/shadi/releases/download/agntcy-shadi-cli-v0.6.1/shadictl-v0.6.1-x86_64-apple-darwin.tar.gz"
      sha256 "420130cba343f9ebfdb4c4f3262061dee06df4cae0a650e6f564ccddf0c72160"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/agntcy/shadi/releases/download/agntcy-shadi-cli-v0.6.1/shadictl-v0.6.1-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "ae6c52c25d3cfd272e5441e2f3356f3123cd94032469dec0bae52a636dffcb34"
    end

    on_intel do
      url "https://github.com/agntcy/shadi/releases/download/agntcy-shadi-cli-v0.6.1/shadictl-v0.6.1-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "305ca5f6c161e017e0920a64a01590c8288716f5f3c5a79655cbe7df61f0c47a"
    end

    depends_on "patchelf" => :build
    depends_on "openssl@3"
  end

  def install
    bin.install "shadictl"

    return unless OS.linux?

    system "patchelf", "--set-rpath", Formula["openssl@3"].opt_lib, bin/"shadictl"
  end

  test do
    assert_match "shadictl", shell_output("#{bin}/shadictl --help")
  end
end
