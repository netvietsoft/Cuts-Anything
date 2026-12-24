# Apache-2.0 — Cuts Anything Triton + Bitwuzla Optional IPC Sidecar
FROM python:3.12-slim

WORKDIR /opt/cuts-triton
COPY protocol.schema.json worker.py ./

USER nobody
ENTRYPOINT ["python", "worker.py"]
