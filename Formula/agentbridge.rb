# Copyright AGNTCY Contributors (https://github.com/agntcy)
# SPDX-License-Identifier: Apache-2.0

class Agentbridge < Formula
  desc "CLI binary for the agentbridge general-purpose agent interconnect."
  homepage "https://github.com/agntcy/shadi"
  version "0.4.0"
  license "Apache-2.0"
  head "https://github.com/agntcy/shadi.git", branch: "main"

  on_macos do
    on_arm do
      url "https://github.com/agntcy/shadi/releases/download/agntcy-agentbridge-cli-v0.4.0/agentbridge-v0.4.0-aarch64-apple-darwin.tar.gz"
      sha256 "ae642db68e6a1a3aae92d005dd963699fdbde07e8285744f84f204e13f5e6f3a"
    end

    on_intel do
      url "https://github.com/agntcy/shadi/releases/download/agntcy-agentbridge-cli-v0.4.0/agentbridge-v0.4.0-x86_64-apple-darwin.tar.gz"
      sha256 "3b975ce012447ba64273cbc8dd766b1b2bd5ae577d36b5a1bc01d0159203487c"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/agntcy/shadi/releases/download/agntcy-agentbridge-cli-v0.4.0/agentbridge-v0.4.0-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "f699281c0f7303452f52115d6ccd6727d13b4b507e2da8d6541ad2f5b31af81c"
    end

    on_intel do
      url "https://github.com/agntcy/shadi/releases/download/agntcy-agentbridge-cli-v0.4.0/agentbridge-v0.4.0-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "413f23d7944d4b46cfd45d962053424a5f4ee7272d609fdeb0a167d7cf19ca3b"
    end
  end

  def install
    bin.install "agentbridge"
  end

  test do
    assert_match "agentbridge", shell_output("#{bin}/agentbridge --help")
  end
end
