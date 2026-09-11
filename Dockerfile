FROM php:8.4-cli-alpine

RUN mkdir -p /app /data \
    && chown -R 82:82 /app /data

COPY --chown=82:82 app/index.php /app/index.php

USER 82:82
EXPOSE 8080

CMD ["php", "-d", "expose_php=0", "-S", "0.0.0.0:8080", "/app/index.php"]
