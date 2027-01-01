FROM php:8.5-fpm-alpine

# pdo_sqlite, curl and OPcache are part of the base image
RUN apk add --no-cache nginx libzip \
    && apk add --no-cache --virtual .build-deps $PHPIZE_DEPS libzip-dev \
    && docker-php-ext-install zip \
    && apk del .build-deps \
    && mv "$PHP_INI_DIR/php.ini-production" "$PHP_INI_DIR/php.ini"

COPY docker/nginx.conf /etc/nginx/http.d/default.conf
COPY docker/php-fpm.conf /usr/local/etc/php-fpm.d/zz-custom.conf

# The web user owns the code so that the self-update can replace it
COPY --chown=www-data:www-data . /var/www/honeypot
WORKDIR /var/www/honeypot

EXPOSE 80

# config/ and data/ are mounted from the host and belong to the host user
# at first; the installer and SQLite need to write there.
CMD ["sh", "-c", "chown -R www-data:www-data . && php-fpm -D && exec nginx -g 'daemon off;'"]
