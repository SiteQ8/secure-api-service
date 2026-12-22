FROM python:3.12-slim

# an account without a password, a shell or a home, and the one folder it may write to
RUN useradd --system --no-create-home --shell /usr/sbin/nologin service \
    && install -d -o service -g service /data

WORKDIR /app
COPY src/ src/

ENV ENVIRONMENT=production HOST=0.0.0.0 PORT=8000 DATABASE_URL=sqlite:////data/service.db PYTHONDONTWRITEBYTECODE=1

USER service
VOLUME /data
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s CMD ["python3", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2)"]
ENTRYPOINT ["python3", "-m", "src.service"]
CMD ["serve"]
