# syntax=docker/dockerfile:1
#
# Reproducible K210 firmware builder for Krux SHRINCS-only POC
# Targets: maixpy_wonder_mv (board=dan) and maixpy_yahboom (board=goE)
#
# Toolchain and dependency pins match ../krux/Dockerfile verbatim.
# Build via: ./firmware/build.sh build wonder_mv|yahboom|all

ARG BASE_IMAGE=build-base

############
# build-base
# Kendryte K210 GCC v8.2.0-20190409, CMake 3.21.0, and /kruxenv Python venv
############
FROM gcc:12-bookworm@sha256:112aacdc53e949b9d2ccefb9ed64930a7fda5e10e007430f244be27e0263220b AS build-base

ARG TOOLCHAIN_JOBS=8
ARG PIP_VERSION="26.2.2"
ARG PIP_SHA256="fd7f4dfa8190e014013b9f08f3e973f4e4c26ffd179a204895533a7254813a70"
ARG ASTOR_VERSION="0.8.1"
ARG ASTOR_SHA256="070a54e890cefb5b3739d19f30f5a5ec840ffc9c50ffa7d23cc9fc1a38ebbfc5"
ARG PYSERIAL_VERSION="3.4"
ARG PYSERIAL_SHA256="e0770fadba80c31013896c7e6ef703f72e7834965954a78e71a3049488d4d7d8"

RUN apt-get update -y && \
    apt-get install --no-install-recommends -y -q \
        wget \
        tar \
        zip \
        unzip \
        build-essential \
        libtool \
        autoconf \
        automake \
        autotools-dev \
        curl \
        libmpc-dev \
        libmpfr-dev \
        libgmp-dev \
        gawk \
        bison \
        flex \
        texinfo \
        gperf \
        patchutils \
        bc \
        zlib1g-dev \
        libexpat-dev \
        libisl-dev \
        ca-certificates \
        python3 \
        python3-pip \
        python3-setuptools \
        python3-venv

RUN mkdir -p /opt && \
    GIT_TERMINAL_PROMPT=0 \
    git clone --depth 1 --branch v8.2.0-20190409 https://github.com/kendryte/kendryte-gnu-toolchain && \
    test "$(git -C kendryte-gnu-toolchain rev-parse HEAD)" = "289ea18741ac1f54e1752e1e7a8f16f1fa880ede"

RUN cd kendryte-gnu-toolchain && \
    sed -i 's|https://github.com/bminor/binutils-gdb.git|https://github.com/riscvarchive/riscv-binutils-gdb.git|' .gitmodules && \
    git submodule sync && \
    git submodule update --init --recursive --depth 1

RUN cd kendryte-gnu-toolchain && \
    export PATH=$PATH:/opt/kendryte-toolchain/bin && \
    ./configure --prefix=/opt/kendryte-toolchain --with-cmodel=medany --with-arch=rv64imafc --with-abi=lp64f --enable-threads=posix --enable-libatomic && \
    make -j"${TOOLCHAIN_JOBS}"

RUN wget https://github.com/Kitware/CMake/releases/download/v3.21.0/cmake-3.21.0.tar.gz && \
    echo "4a42d56449a51f4d3809ab4d3b61fd4a96a469e56266e896ce1009b5768bd2ab  cmake-3.21.0.tar.gz" | sha256sum -c && \
    tar -xzf cmake-3.21.0.tar.gz && \
    cd cmake-3.21.0 && ./bootstrap --parallel="${TOOLCHAIN_JOBS}" && make -j"${TOOLCHAIN_JOBS}" && make install && \
    cd / && rm -rf cmake-3.21.0 cmake-3.21.0.tar.gz

RUN python3 -m venv /kruxenv && \
    wget -O /tmp/pip-${PIP_VERSION}-py3-none-any.whl \
        "https://files.pythonhosted.org/packages/3f/06/3e4420302363fbb71be3c7f35ce042f54bfca330e3e66b3a2e3c4cca579f/pip-${PIP_VERSION}-py3-none-any.whl" && \
    wget -O /tmp/astor-${ASTOR_VERSION}-py2.py3-none-any.whl \
        "https://files.pythonhosted.org/packages/c3/88/97eef84f48fa04fbd6750e62dcceafba6c63c81b7ac1420856c8dcc0a3f9/astor-${ASTOR_VERSION}-py2.py3-none-any.whl" && \
    wget -O /tmp/pyserial-${PYSERIAL_VERSION}-py2.py3-none-any.whl \
        "https://files.pythonhosted.org/packages/0d/e4/2a744dd9e3be04a0c0907414e2a01a7c88bb3915cbe3c8cc06e209f59c30/pyserial-${PYSERIAL_VERSION}-py2.py3-none-any.whl" && \
    echo "${PIP_SHA256}  /tmp/pip-${PIP_VERSION}-py3-none-any.whl" | sha256sum -c && \
    echo "${ASTOR_SHA256}  /tmp/astor-${ASTOR_VERSION}-py2.py3-none-any.whl" | sha256sum -c && \
    echo "${PYSERIAL_SHA256}  /tmp/pyserial-${PYSERIAL_VERSION}-py2.py3-none-any.whl" | sha256sum -c && \
    /kruxenv/bin/python -m pip install --no-index /tmp/pip-${PIP_VERSION}-py3-none-any.whl && \
    /kruxenv/bin/python -m pip install --no-index \
        /tmp/astor-${ASTOR_VERSION}-py2.py3-none-any.whl \
        /tmp/pyserial-${PYSERIAL_VERSION}-py2.py3-none-any.whl && \
    rm -f /tmp/*.whl

############
# build-software
# Stage Krux MaixPy + Kboot + hardware drivers, inject modshrincs + SHRINCS UI
############
FROM ${BASE_IMAGE} AS build-software
ARG DEVICE="maixpy_wonder_mv"
ENV DEVICE_BUILTIN="firmware/MaixPy/projects/${DEVICE}/builtin_py"
RUN mkdir -p /src
WORKDIR /src

# Copy staged Krux vendor/embit, firmware (MaixPy + Kboot), and Krux src
COPY ./krux/vendor vendor
RUN /kruxenv/bin/pip install vendor/embit && \
    rm -rf vendor/embit/src/embit/util/prebuilt && \
    rm -rf vendor/embit/src/embit/liquid && \
    rm -f vendor/embit/src/embit/psbtview.py && \
    rm -f vendor/embit/src/embit/slip39.py && \
    rm -f vendor/embit/src/embit/wordlists/slip39.py && \
    rm -f vendor/embit/src/embit/util/ctypes_secp256k1.py && \
    rm -f vendor/embit/src/embit/util/py_secp256k1.py && \
    rm -f vendor/embit/src/embit/util/py_ripemd160.py && \
    find vendor/embit -type d -name '__pycache__' -exec rm -rf {} + -depth

COPY ./krux/firmware firmware
RUN find firmware -type d -name '__pycache__' -exec rm -rf {} + -depth

RUN cp -r vendor/embit/src/embit "${DEVICE_BUILTIN}"

COPY ./krux/src src
RUN rm -f src/boot.py && \
    find src -type d -name '__pycache__' -exec rm -rf {} + -depth && \
    cp -r src/. "${DEVICE_BUILTIN}"

# Inject audited C99 SHRINCS core + MicroPython modshrincs binding into staged MaixPy
COPY ./shrincs_core firmware/MaixPy/components/micropython/port/src/shrincs
COPY ./modshrincs/modshrincs.c firmware/MaixPy/components/micropython/port/src/shrincs/modshrincs.c
COPY ./patch_maixpy.py /tmp/patch_maixpy.py
RUN python3 /tmp/patch_maixpy.py /src/firmware/MaixPy && rm -f /tmp/patch_maixpy.py

# Inject SHRINCS-only frozen _boot.py and shrincs_hw UI package
COPY ./py/_boot.py "${DEVICE_BUILTIN}/_boot.py"
COPY ./py/shrincs_hw "${DEVICE_BUILTIN}/shrincs_hw"
RUN find "${DEVICE_BUILTIN}" -type d -name '__pycache__' -exec rm -rf {} + -depth

############
# build-firmware
# Cross-compile MaixPy + modshrincs + frozen SHRINCS UI into firmware.bin
############
FROM build-software AS build-firmware
ARG DEVICE="maixpy_wonder_mv"
WORKDIR /src/firmware/MaixPy

RUN if [ -d "projects/${DEVICE}/compile/overrides" ]; then \
        cp -rf "projects/${DEVICE}/compile/overrides/." ./; \
    fi

RUN cd "projects/${DEVICE}" && \
    /kruxenv/bin/python project.py clean && \
    /kruxenv/bin/python project.py distclean && \
    /kruxenv/bin/python project.py build && \
    mv build/maixpy.bin build/firmware.bin

############
# build
# Package firmware.bin with Kboot bootloader into kboot.kfpkg
############
FROM build-firmware AS build
ARG DEVICE="maixpy_wonder_mv"
WORKDIR /src/firmware/Kboot/build
RUN cp "/src/firmware/MaixPy/projects/${DEVICE}/build/firmware.bin" . && \
    sed -i -e 's/\r$//' *.sh && \
    ./CLEAN.sh && ./BUILD.sh
