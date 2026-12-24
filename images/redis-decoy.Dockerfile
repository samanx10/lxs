FROM python:3.12-alpine
RUN addgroup -S -g 10001 falsedoor && adduser -S -D -H -u 10001 -G falsedoor falsedoor
WORKDIR /app
COPY images/redis-decoy/server.py /app/server.py
RUN chmod 0555 /app/server.py && mkdir -p /var/log/falsedoor && chown -R 10001:10001 /var/log/falsedoor
USER 10001:10001
EXPOSE 6379
CMD ["python3", "/app/server.py"]
