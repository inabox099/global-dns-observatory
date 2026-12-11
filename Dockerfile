FROM python:3.15-slim
WORKDIR /app
COPY requirements.lock pyproject.toml README.md ./
RUN pip install --no-cache-dir -r requirements.lock
COPY apps apps
COPY src src
COPY config/root-hints.txt config/inventory.example.yaml config/
COPY deploy deploy
RUN pip install --no-cache-dir --no-deps . && useradd --uid 10001 --create-home observatory
USER 10001
ENV PYTHONUNBUFFERED=1
CMD ["observatory", "--help"]
