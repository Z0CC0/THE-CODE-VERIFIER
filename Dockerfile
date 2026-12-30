# THE CODE VERIFIER with all the tools already inside.
#
#   docker run --rm -v "$PWD:/progetto" ghcr.io/z0cc0/the-code-verifier verifica /progetto --no-installa
#   docker run --rm -v "%cd%:/progetto" ghcr.io/z0cc0/the-code-verifier scan /progetto      (Windows, cmd)
#
# On Linux, to have the report files in your own name: --user "$(id -u):$(id -g)".

# Languages taken from the official images: Go for golangci-lint, .NET for the analyzers, Rust for clippy.
FROM golang:1-bookworm AS go
FROM mcr.microsoft.com/dotnet/sdk:8.0-bookworm-slim AS dotnet
FROM rust:1-slim-bookworm AS rust

FROM python:3.12-slim-bookworm

ARG DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      git ca-certificates curl \
      cppcheck \
      default-jre-headless \
      libxml2 libcurl4 \
      php-cli php-xml php-mbstring \
      ruby ruby-dev build-essential \
      nodejs npm \
 && rm -rf /var/lib/apt/lists/*

COPY --from=go /usr/local/go /usr/local/go
COPY --from=dotnet /usr/share/dotnet /usr/share/dotnet
COPY --from=rust /usr/local/cargo /usr/local/cargo
COPY --from=rust /usr/local/rustup /usr/local/rustup
ENV PATH="/usr/local/cargo/bin:/usr/local/go/bin:/usr/share/dotnet:${PATH}" \
    CARGO_HOME=/usr/local/cargo RUSTUP_HOME=/usr/local/rustup \
    DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 DOTNET_ROOT=/usr/share/dotnet \
    TCV_TOOLS_DIR=/opt/tcv/strumenti PYTHONUTF8=1
RUN rustup component add clippy && chmod -R a+rwX /usr/local/cargo /usr/local/rustup
# PowerShell (for PSScriptAnalyzer) as a .NET tool: it uses the SDK already copied above
RUN dotnet tool install --tool-path /opt/pwsh PowerShell --version "7.4.*" \
 && ln -s /opt/pwsh/pwsh /usr/local/bin/pwsh && pwsh -NoProfile -Command '$PSVersionTable.PSVersion.ToString()'

WORKDIR /opt/tcv
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir ".[scanners,ai]" checkov pip-audit flawfinder

# The tools published on GitHub: TCV downloads them, checking the digest of every file.
RUN --mount=type=secret,id=github_token \
    GITHUB_TOKEN="$(cat /run/secrets/github_token 2>/dev/null || true)" \
    tcv setup --yes --only gitleaks,trivy,osv-scanner,hadolint,opengrep,shellcheck,golangci-lint,pmd,spotbugs,phpstan,psalm,swiftlint,detekt,capa,zizmor,actionlint,squawk,lychee,trufflehog,kube-linter,psscriptanalyzer,tsc,jscpd,pyright,flow-js \
 && chmod -R a+rX /opt/tcv/strumenti
RUN gem install --no-document rubocop brakeman && npm install --global --no-fund --no-audit eslint

WORKDIR /progetto
ENTRYPOINT ["tcv"]
CMD ["--help"]
