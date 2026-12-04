# Copyright AGNTCY Contributors (https://github.com/agntcy)
# SPDX-License-Identifier: Apache-2.0

class Shadictl < Formula
  desc "Command-line interface for SHADI policy, secrets, memory, and sandboxing."
  homepage "https://github.com/agntcy/shadi"
  version "0.4.0"
  license "Apache-2.0"
  head "https://github.com/agntcy/shadi.git", branch: "main"

  on_macos do
    on_arm do
      url "https://github.com/agntcy/shadi/releases/download/agntcy-shadi-cli-v0.4.0/shadictl-v0.4.0-aarch64-apple-darwin.tar.gz"
      sha256 "e677df9b0843d497ddb498b80e6d6359d30d1758737c06ee9792ac148d2ce50c"
    end

    on_intel do
      url "https://github.com/agntcy/shadi/releases/download/agntcy-shadi-cli-v0.4.0/shadictl-v0.4.0-x86_64-apple-darwin.tar.gz"
      sha256 "acfe3881e57c4c74546eaa279c576121594c0f99eb65ec90870a4b427055217c"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/agntcy/shadi/releases/download/agntcy-shadi-cli-v0.4.0/shadictl-v0.4.0-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "a746852894f061eb4036b72135f9e26c51b2a47245d180d4b3504d55e1d5ad19"
    end

    on_intel do
      url "https://github.com/agntcy/shadi/releases/download/agntcy-shadi-cli-v0.4.0/shadictl-v0.4.0-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "03299775aa9ddcde773a672f23326560a62d4e4d34db8edfbdf6c38adec4164f"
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
