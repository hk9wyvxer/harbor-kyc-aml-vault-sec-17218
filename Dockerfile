FROM python:3.12-slim
WORKDIR /workspace
COPY environment/ /workspace/environment/
ENV PYTHONPATH=/workspace/environment
ENV KYB_DB=/workspace/kyb.db
EXPOSE 8000
CMD ["python3", "-m", "app.main"]
