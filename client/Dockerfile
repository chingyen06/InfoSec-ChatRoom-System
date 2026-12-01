FROM python:3.12-slim

WORKDIR /workspace

COPY client/requirements.txt /tmp/requirements.txt

RUN pip install --no-cache-dir -r /tmp/requirements.txt

ENV PYTHONPATH=/workspace

CMD ["sleep", "infinity"]
