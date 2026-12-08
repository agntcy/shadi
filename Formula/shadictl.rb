# Copyright AGNTCY Contributors (https://github.com/agntcy)
# SPDX-License-Identifier: Apache-2.0

class Shadictl < Formula
  desc "Command-line interface for SHADI policy, secrets, memory, and sandboxing."
  homepage "https://github.com/agntcy/shadi"
  version "0.6.0"
  license "Apache-2.0"
  head "https://github.com/agntcy/shadi.git", branch: "main"

  on_macos do
    on_arm do
      url "https://github.com/agntcy/shadi/releases/download/agntcy-shadi-cli-v0.6.0/shadictl-v0.6.0-aarch64-apple-darwin.tar.gz"
      sha256 "df0b4ec8e93e398e925578d6a149a3b4b81792f4bde9f19bb7f9d0064dca3dc1"
    end

    on_intel do
      url "https://github.com/agntcy/shadi/releases/download/agntcy-shadi-cli-v0.6.0/shadictl-v0.6.0-x86_64-apple-darwin.tar.gz"
      sha256 "89f1cf4eda57b04394c1efbb91d38043107659b44ca3e44d06dd815196da56f8"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/agntcy/shadi/releases/download/agntcy-shadi-cli-v0.6.0/shadictl-v0.6.0-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "dd18b1041a90eb9a24dbf378c11daf202c5631f7445614b4fb8fbbc923d705ee"
    end

    on_intel do
      url "https://github.com/agntcy/shadi/releases/download/agntcy-shadi-cli-v0.6.0/shadictl-v0.6.0-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "393582368bcae78d3c1201d8a03749cdcbeff74365873b75cd9158dbd3d6a09d"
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
