# Copyright AGNTCY Contributors (https://github.com/agntcy)
# SPDX-License-Identifier: Apache-2.0

class Shadictl < Formula
  desc "Command-line interface for SHADI policy, secrets, memory, and sandboxing."
  homepage "https://github.com/agntcy/shadi"
  version "0.5.0"
  license "Apache-2.0"
  head "https://github.com/agntcy/shadi.git", branch: "main"

  on_macos do
    on_arm do
      url "https://github.com/agntcy/shadi/releases/download/agntcy-shadi-cli-v0.5.0/shadictl-v0.5.0-aarch64-apple-darwin.tar.gz"
      sha256 "b6cc1b963534ae17183984d9ab21505a22a4e675a8fc2492d61d42f75bd393a7"
    end

    on_intel do
      url "https://github.com/agntcy/shadi/releases/download/agntcy-shadi-cli-v0.5.0/shadictl-v0.5.0-x86_64-apple-darwin.tar.gz"
      sha256 "7e58183e11bc3ad42f031d41d23410dcc09ee194a36525961918154382a42b59"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/agntcy/shadi/releases/download/agntcy-shadi-cli-v0.5.0/shadictl-v0.5.0-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "a511192f1b77f281a18b20d82afcf2c51dd42badbdd09e964066a728dbacba2d"
    end

    on_intel do
      url "https://github.com/agntcy/shadi/releases/download/agntcy-shadi-cli-v0.5.0/shadictl-v0.5.0-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "89b4e348ce97d94cf436a70784be45e88ed7f0425a4151a7ed936e643bc171e8"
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
