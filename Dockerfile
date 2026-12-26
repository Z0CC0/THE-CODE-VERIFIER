# THE CODE VERIFIER con tutti gli strumenti gia' dentro.
#
#   docker run --rm -v "$PWD:/progetto" ghcr.io/z0cc0/the-code-verifier verifica /progetto --no-installa
#   docker run --rm -v "%cd%:/progetto" ghcr.io/z0cc0/the-code-verifier scan /progetto      (Windows, cmd)
#
# Su Linux, per avere i file del report a nome proprio: --user "$(id -u):$(id -g)".

# Linguaggi presi dalle immagini ufficiali: Go per golangci-lint, .NET per gli analizzatori, Rust per clippy.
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
# PowerShell (per PSScriptAnalyzer) come strumento di .NET: usa l'SDK gia' copiato sopra
RUN dotnet tool install --tool-path /opt/pwsh PowerShell --version "7.4.*" \
 && ln -s /opt/pwsh/pwsh /usr/local/bin/pwsh && pwsh -NoProfile -Command '$PSVersionTable.PSVersion.ToString()'

WORKDIR /opt/tcv
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir ".[scanners,ai]" checkov pip-audit flawfinder

# Gli strumenti pubblicati su GitHub: li scarica TCV, controllando l'impronta di ogni file.
RUN --mount=type=secret,id=github_token \
    GITHUB_TOKEN="$(cat /run/secrets/github_token 2>/dev/null || true)" \
    tcv setup --yes --only gitleaks,trivy,osv-scanner,hadolint,opengrep,shellcheck,golangci-lint,pmd,spotbugs,phpstan,psalm,swiftlint,detekt,capa,zizmor,actionlint,squawk,lychee,trufflehog,kube-linter,psscriptanalyzer,tsc,jscpd,pyright,flow-js \
 && chmod -R a+rX /opt/tcv/strumenti
RUN gem install --no-document rubocop brakeman && npm install --global --no-fund --no-audit eslint

WORKDIR /progetto
ENTRYPOINT ["tcv"]
CMD ["--help"]
