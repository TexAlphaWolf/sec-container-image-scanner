# The trap: an image with problems planted on purpose, to measure what each scanner finds.
# Every token and key is random and generated during the build, so none is stored in this repository.
# Nothing here is a real credential; the image is never pushed anywhere.
FROM python:3.12-slim-bookworm

# 1. secrets that stay visible, and a Docker registry login
COPY plant.py /tmp/plant.py
RUN python3 /tmp/plant.py visible && rm /tmp/plant.py

# 2. secrets written in one layer and deleted in the next: gone from the final file system, still in the image
COPY plant.py /tmp/plant.py
RUN python3 /tmp/plant.py hidden && rm /tmp/plant.py
RUN rm -f /root/.aws/credentials /app/old.env

# 3. old Python packages with published vulnerabilities, and an old npm package (only its package.json)
RUN pip install --no-cache-dir requests==2.19.1 urllib3==1.23
RUN mkdir -p /app/node_modules/lodash \
 && printf '{"name": "lodash", "version": "4.17.15", "description": "planted"}\n' > /app/node_modules/lodash/package.json

# 4. configuration: a password in the environment, a token in the build history, SSH exposed, a setuid copy,
#    a world-writable file, apt lists left behind, no USER and no HEALTHCHECK
ENV DB_PASSWORD=trap-password-not-real
ARG BUILD_TOKEN=trap-build-token-not-real
RUN echo "built with ${BUILD_TOKEN}" > /app/build-info.txt
RUN cp /bin/true /usr/local/bin/helper && chmod 4755 /usr/local/bin/helper \
 && touch /app/data.txt && chmod 666 /app/data.txt
RUN apt-get update
EXPOSE 22 8080
WORKDIR /app
CMD ["python3", "-m", "http.server", "8080"]
