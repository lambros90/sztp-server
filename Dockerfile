FROM python:3.12-slim AS base

RUN apt-get update && \
    apt-get install -y --no-install-recommends openssl && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

EXPOSE 7000

ENTRYPOINT ["python3", "app.py"]
CMD ["--host", "0.0.0.0", "--port", "7000"]
