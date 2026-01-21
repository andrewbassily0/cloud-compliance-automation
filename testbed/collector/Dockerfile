FROM python:3.11-slim
WORKDIR /collector
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY collect_runtime_evidence.py .
CMD ["python", "collect_runtime_evidence.py"]
