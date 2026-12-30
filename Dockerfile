FROM python:3.12-slim
WORKDIR /workspace
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/workspace/environment
COPY requirements.lock /workspace/requirements.lock
RUN pip install --no-cache-dir -r requirements.lock
COPY environment/ /workspace/environment/
COPY db/init/ /workspace/db/init/
COPY fixtures/ /workspace/fixtures/
COPY instruction.md /workspace/instruction.md
EXPOSE 8080
CMD ["python3", "-B", "-m", "app.main"]
