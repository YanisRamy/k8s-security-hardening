# syntax=docker/dockerfile:1
# Multi-stage build producing a distroless, non-root image with no shell and no
# package manager - the smallest attack surface for the web tier.

FROM python:3.13-slim AS build
WORKDIR /src
COPY requirements.txt .
# Install dependencies into a self-contained directory we can copy wholesale.
# psycopg[binary] bundles its own libpq, so the final image needs no system libs.
RUN pip install --no-cache-dir --target=/deps -r requirements.txt

FROM gcr.io/distroless/python3-debian12:nonroot
WORKDIR /app
ENV PYTHONPATH=/deps \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
COPY --from=build /deps /deps
COPY app.py .
# distroless:nonroot runs as uid 65532. The entrypoint is the Python interpreter,
# so CMD passes arguments to it: run gunicorn as a module.
EXPOSE 8080
USER 65532:65532
CMD ["-m", "gunicorn", "--bind", "0.0.0.0:8080", "--workers", "2", \
     "--access-logfile", "-", "app:app"]
