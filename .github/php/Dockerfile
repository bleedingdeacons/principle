# PHP with X-Wing, for the GitHub runner: see ci.yml.
#
# ext-sodium has sodium_crypto_kem_* only when it was built against libsodium
# 1.0.22 or later. Debian's is older, and Ubuntu's PHP has sodium compiled in,
# so it cannot be swapped there. pcov is built from its repository because the
# PECL release does not compile on 8.6. As in wp-dev-tools' wp-plugin-ci image.
ARG PHP_VERSION=8.6
FROM php:${PHP_VERSION}-cli

ARG PCOV_COMMIT=3795c08561d69ca7f55f693492de59a65a6a182d
ARG LIBSODIUM_VERSION=1.0.22
ARG LIBSODIUM_SHA256=adbdd8f16149e81ac6078a03aca6fc03b592b89ef7b5ed83841c086191be3349

COPY --from=mlocati/php-extension-installer:2 /usr/bin/install-php-extensions /usr/local/bin/

RUN set -eux; \
    install-php-extensions mbstring; \
    apt-get update; \
    apt-get install -y --no-install-recommends $PHPIZE_DEPS; \
    curl -fsSL "https://codeload.github.com/krakjoe/pcov/tar.gz/${PCOV_COMMIT}" | tar -xz -C /tmp; \
    (cd "/tmp/pcov-${PCOV_COMMIT}" && phpize && ./configure --enable-pcov && make -j"$(nproc)" && make install); \
    docker-php-ext-enable pcov; \
    curl -fsSLo /tmp/libsodium.tar.gz "https://download.libsodium.org/libsodium/releases/libsodium-${LIBSODIUM_VERSION}.tar.gz"; \
    echo "${LIBSODIUM_SHA256}  /tmp/libsodium.tar.gz" | sha256sum -c -; \
    tar -xzf /tmp/libsodium.tar.gz -C /tmp; \
    (cd "/tmp/libsodium-${LIBSODIUM_VERSION}" && ./configure --prefix=/usr/local --disable-static && make -j"$(nproc)" && make install); \
    ldconfig; \
    docker-php-source extract; \
    (cd /usr/src/php/ext/sodium && phpize && PKG_CONFIG_PATH=/usr/local/lib/pkgconfig ./configure --with-sodium && make -j"$(nproc)" && make install); \
    docker-php-source delete; \
    rm -rf /tmp/pcov-* /tmp/libsodium* /var/lib/apt/lists/*

USER www-data
