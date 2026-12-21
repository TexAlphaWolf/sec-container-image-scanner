FROM python:3.14-slim

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
COPY bench ./bench
RUN pip install --no-cache-dir . \
    && useradd --system --no-create-home --uid 10001 imgscan \
    && install -d -o imgscan /data

USER imgscan
WORKDIR /data
ENV MPLCONFIGDIR=/tmp/matplotlib
ENTRYPOINT ["imgscan"]
CMD ["--help"]
