# Copyright AGNTCY Contributors (https://github.com/agntcy)
# SPDX-License-Identifier: Apache-2.0

class Shadictl < Formula
  desc "Command-line interface for SHADI policy, secrets, memory, and SLIM operations."
  homepage "https://github.com/agntcy/shadi"
  version "0.3.0"
  license "Apache-2.0"
  head "https://github.com/agntcy/shadi.git", branch: "main"

  on_macos do
    on_arm do
      url "https://github.com/agntcy/shadi/releases/download/agntcy-shadi-cli-v0.3.0/shadictl-v0.3.0-aarch64-apple-darwin.tar.gz"
      sha256 "875608a1b92f8f6e4bd8462cb8460b31288aaa212c1b0aec5db3fa41096f5db9"
    end

    on_intel do
      url "https://github.com/agntcy/shadi/releases/download/agntcy-shadi-cli-v0.3.0/shadictl-v0.3.0-x86_64-apple-darwin.tar.gz"
      sha256 "7c49aaef12f7ebb1c0ba5b6b261e6fc01c767c948b04850f237e3e871ddafc61"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/agntcy/shadi/releases/download/agntcy-shadi-cli-v0.3.0/shadictl-v0.3.0-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "1fb562bac41710aaf7101ad89b883bad4fff4b4c10f3ca053ce51e9dc874b05f"
    end

    on_intel do
      url "https://github.com/agntcy/shadi/releases/download/agntcy-shadi-cli-v0.3.0/shadictl-v0.3.0-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "7f27779f7adbdb4395f39796af89a2c609786472caf00b75e37c791bceaa3b53"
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
