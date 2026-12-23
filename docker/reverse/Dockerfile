# Polaris reverse-engineering sandbox: saturn-sandbox + offline RE toolchain.
#
# Build:   docker build -t polaris/saturn-sandbox-re:latest docker/reverse
# Mirrors: --build-arg APT_MIRROR=http://mirrors.tuna.tsinghua.edu.cn/ubuntu
#          --build-arg PYPI_INDEX_URL=https://pypi.tuna.tsinghua.edu.cn/simple
#          --build-arg MAVEN_MIRROR=https://maven.aliyun.com/repository/public
#          --build-arg GH=<github mirror prefix, default https://github.com>
#
# Slow downloads live in their own stages (dl, unidbg) so editing the final stage never re-downloads them.
ARG BASE_IMAGE=ghcr.io/saturn-universe/saturn/saturn-sandbox:latest

# ---------------------------------------------------------------- stage: GitHub releases + pycdc build
FROM ${BASE_IMAGE} AS dl
ARG GH=https://github.com
ARG GH_RAW=https://raw.githubusercontent.com
ARG JADX_VERSION=1.5.7
ARG APKTOOL_VERSION=3.0.3
ARG GHIDRA_VERSION=12.2
ARG GHIDRA_DATE=20261016
ARG GORESYM_VERSION=3.4.1
ARG UPX_VERSION=5.3.1
ARG WABT_VERSION=1.0.42
ARG PYCDC_COMMIT=b4289760970d
ARG PYINSTXTRACTOR_COMMIT=815d31cf26bc
ARG FINDCRYPT_COMMIT=044644b9c52a
USER root
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
WORKDIR /tmp/dl
# GitHub downloads over flaky links: HTTP/1.1 (HTTP/2 resets give curl exit 92), retries on any error.
RUN printf -- '--http1.1\n--retry 8\n--retry-all-errors\n--retry-delay 5\n--connect-timeout 30\n--speed-limit 1024\n--speed-time 60\n' > /root/.curlrc && \
    git config --global http.version HTTP/1.1
RUN set -eux; mkdir -p /out/opt/jadx /out/opt/re-tools /out/bin; \
    curl -fsSL "${GH}/skylot/jadx/releases/download/v${JADX_VERSION}/jadx-${JADX_VERSION}.zip" -o jadx.zip; \
    unzip -q jadx.zip -d /out/opt/jadx; \
    curl -fsSL "${GH}/iBotPeaches/Apktool/releases/download/v${APKTOOL_VERSION}/apktool_${APKTOOL_VERSION}.jar" -o /out/opt/apktool.jar; \
    curl -fsSL "${GH}/mandiant/GoReSym/releases/download/v${GORESYM_VERSION}/GoReSym-linux.zip" -o goresym.zip; \
    unzip -q -j goresym.zip -d goresym && install -m 755 goresym/GoReSym /out/bin/GoReSym; \
    curl -fsSL "${GH}/upx/upx/releases/download/v${UPX_VERSION}/upx-${UPX_VERSION}-amd64_linux.tar.xz" | tar -xJ; \
    install -m 755 "upx-${UPX_VERSION}-amd64_linux/upx" /out/bin/upx; \
    curl -fsSL "${GH}/WebAssembly/wabt/releases/download/${WABT_VERSION}/wabt-${WABT_VERSION}-linux-x64.tar.gz" | tar -xz -C /out/opt; \
    mv "/out/opt/wabt-${WABT_VERSION}" /out/opt/wabt; \
    curl -fsSL "${GH_RAW}/extremecoders-re/pyinstxtractor/${PYINSTXTRACTOR_COMMIT}/pyinstxtractor.py" -o /out/opt/re-tools/pyinstxtractor.py; \
    curl -fsSL "${GH_RAW}/polymorf/findcrypt-yara/${FINDCRYPT_COMMIT}/findcrypt3.rules" -o /out/opt/re-tools/findcrypt3.rules
RUN set -eux; \
    git clone -q "${GH}/zrax/pycdc" && cd pycdc && git checkout -q "${PYCDC_COMMIT}" && \
    cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release >/dev/null && cmake --build build >/dev/null && \
    install -m 755 build/pycdc build/pycdas /out/bin/
# Ghidra is OPTIONAL (~550 MB). Either drop ghidra_*_PUBLIC_*.zip into docker/reverse/vendor/ (gitignored),
# or pass --build-arg WITH_GHIDRA=1 to download it from GitHub. Default: skipped (ghidra-decomp then says so).
COPY vendor/ /tmp/vendor/
ARG WITH_GHIDRA=0
RUN set -eux; \
    zip="$(ls /tmp/vendor/ghidra_*_PUBLIC_*.zip 2>/dev/null | head -1 || true)"; \
    if [ -z "$zip" ] && [ "${WITH_GHIDRA}" = "1" ]; then \
      url="${GH}/NationalSecurityAgency/ghidra/releases/download/Ghidra_${GHIDRA_VERSION}_build/ghidra_${GHIDRA_VERSION}_PUBLIC_${GHIDRA_DATE}.zip"; \
      for i in $(seq 1 12); do \
        curl -fSL --connect-timeout 30 --speed-limit 1024 --speed-time 60 -C - -o ghidra.zip "$url" && unzip -tq ghidra.zip >/dev/null && break; \
        echo "ghidra download attempt $i failed, resuming"; sleep 5; \
      done; \
      zip=ghidra.zip; \
    fi; \
    if [ -z "$zip" ]; then echo "Ghidra skipped (no vendor zip, WITH_GHIDRA!=1)"; exit 0; fi; \
    unzip -q "$zip" -d /out/opt && rm -f ghidra.zip && mv /out/opt/ghidra_*_PUBLIC /out/opt/ghidra; \
    rm -rf /out/opt/ghidra/docs /out/opt/ghidra/Extensions/Eclipse \
           /out/opt/ghidra/Ghidra/Features/*/os/win_x86_64 /out/opt/ghidra/Ghidra/Features/*/os/mac_* \
           /out/opt/ghidra/Ghidra/Features/*/os/linux_arm_64 /out/opt/ghidra/GPL/*/os/win_* /out/opt/ghidra/GPL/*/os/mac_*

# ---------------------------------------------------------------- stage: unidbg jars (offline JNI .so emulation)
FROM ${BASE_IMAGE} AS unidbg
ARG APT_MIRROR=""
ARG MAVEN_MIRROR=""
# 0.9.9 ships unicorn 1.0.15 whose linux_64 libunicorn_java.so is broken (undefined symbol helper_div_i32)
ARG UNIDBG_VERSION=0.9.8
USER root
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
RUN if [ -n "${APT_MIRROR}" ]; then \
      sed -i "s|http://archive.ubuntu.com/ubuntu|${APT_MIRROR}|g; s|http://security.ubuntu.com/ubuntu|${APT_MIRROR}|g" /etc/apt/sources.list.d/ubuntu.sources 2>/dev/null || true; \
    fi && apt-get update && apt-get install -y --no-install-recommends openjdk-25-jdk-headless maven
COPY unidbg/pom.xml /tmp/unidbg/pom.xml
RUN cd /tmp/unidbg && \
    if [ -n "${MAVEN_MIRROR}" ]; then \
      printf '<settings><mirrors><mirror><id>m</id><mirrorOf>central</mirrorOf><url>%s</url></mirror></mirrors></settings>' "${MAVEN_MIRROR}" > settings.xml; \
      MVN_SETTINGS="-s settings.xml"; \
    fi && \
    mvn -q -B ${MVN_SETTINGS:-} -Dunidbg.version="${UNIDBG_VERSION}" dependency:copy-dependencies \
      -DoutputDirectory=/out/unidbg/lib -DincludeScope=runtime && \
    ls /out/unidbg/lib/unidbg-android-*.jar

# ---------------------------------------------------------------- final image
FROM ${BASE_IMAGE}
ARG APT_MIRROR=""
ARG PYPI_INDEX_URL=""
ARG ILSPYCMD_VERSION=9.1.0.7988
USER root
SHELL ["/bin/bash", "-o", "pipefail", "-c"]

# apt: JDK 25 (Ghidra 12.2 requires >= 25; also runs jadx/apktool/unidbg), .NET SDK (ilspycmd), firmware/archive tools, yara
RUN if [ -n "${APT_MIRROR}" ]; then \
      sed -i "s|http://archive.ubuntu.com/ubuntu|${APT_MIRROR}|g; s|http://security.ubuntu.com/ubuntu|${APT_MIRROR}|g" /etc/apt/sources.list /etc/apt/sources.list.d/ubuntu.sources 2>/dev/null || true; \
    fi && \
    apt-get update && \
    apt-get install -y --no-install-recommends \
      openjdk-25-jdk-headless \
      dotnet-sdk-8.0 \
      binwalk squashfs-tools p7zip-full cpio mtd-utils lz4 zstd lzop \
      yara xxd bsdextrautils \
      android-sdk-libsparse-utils && \
    rm -rf /var/lib/apt/lists/*

# Python RE libraries into the existing security venv (PIP_TARGET must be unset here)
RUN env -u PIP_TARGET /opt/saturn-sec-venv/bin/pip install --no-cache-dir \
      ${PYPI_INDEX_URL:+--index-url "${PYPI_INDEX_URL}"} \
      angr capstone unicorn keystone-engine lief pyelftools \
      androguard dnfile yara-python \
      uncompyle6 xdis \
      ubi_reader jefferson && \
    ln -sf /opt/saturn-sec-venv/bin/androguard /usr/local/bin/androguard

# .NET decompiler (ilspycmd)
ENV DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1
RUN dotnet tool install --tool-path /opt/dotnet-tools ilspycmd --version "${ILSPYCMD_VERSION}" && \
    ln -sf /opt/dotnet-tools/ilspycmd /usr/local/bin/ilspycmd && \
    rm -rf /root/.nuget /tmp/NuGetScratch*

COPY --from=dl /out/opt/ /opt/
COPY --from=dl /out/bin/ /usr/local/bin/
COPY --from=unidbg /out/unidbg/ /opt/unidbg/
RUN ln -sf /opt/jadx/bin/jadx /usr/local/bin/jadx && \
    for b in /opt/wabt/bin/*; do ln -sf "$b" /usr/local/bin/; done && \
    printf '#!/bin/sh\nexec java -Xmx1g -jar /opt/apktool.jar "$@"\n' > /usr/local/bin/apktool && \
    printf '#!/bin/sh\nexec python3 /opt/re-tools/pyinstxtractor.py "$@"\n' > /usr/local/bin/pyinstxtractor && \
    printf '#!/bin/sh\n# usage: findcrypt <file>  -> crypto constants (AES/DES/TEA/RC4/MD5/SHA/CRC/Base64/...) with offsets\nexec yara -s -w /opt/re-tools/findcrypt3.rules "$@"\n' > /usr/local/bin/findcrypt && \
    chmod 755 /usr/local/bin/apktool /usr/local/bin/pyinstxtractor /usr/local/bin/findcrypt

# One-shot wrappers (changed most often: keep last)
COPY bin/ /opt/re-tools/bin/
COPY ghidra_scripts/ /opt/re-tools/ghidra_scripts/
RUN chmod 755 /opt/re-tools/bin/* && for b in /opt/re-tools/bin/*; do ln -sf "$b" /usr/local/bin/; done

# Worker containers are capped at ~2 GiB: keep JVM heaps well below that.
ENV JAVA_HOME=/usr/lib/jvm/java-25-openjdk-amd64 \
    JADX_OPTS="-Xmx1200m" \
    GHIDRA_HOME=/opt/ghidra \
    GHIDRA_HEADLESS_MAXMEM=1200M

USER saturn
WORKDIR /workspace
