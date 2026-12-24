# Apache-2.0 — Cuts Anything OpenCTI External Import Sidecar
FROM python:3.12-slim

WORKDIR /opt/cuts-opencti
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY connector.py .

ENV CUTS_BIN=/usr/local/bin/cuts
ENV CUTS_WORKDIR=/tmp/cuts-work

USER nobody
ENTRYPOINT ["python", "connector.py"]
