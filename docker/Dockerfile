FROM python:3.12-slim

WORKDIR /app

COPY . .

RUN pip install --no-cache-dir -r requirements.txt

# Run the relay without root privileges.
RUN groupadd --system --gid 10001 relay && \
    useradd --system --uid 10001 --gid relay \
    --no-create-home relay && \
    mkdir -p /app/state && \
    chown relay:relay /app/state

USER relay

CMD ["python", "server.py"]
