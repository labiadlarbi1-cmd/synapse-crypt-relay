FROM python:3.12-slim
WORKDIR /app
COPY synapse_cloud_relay.py /app/synapse_cloud_relay.py
ENV PYTHONUNBUFFERED=1
EXPOSE 8765
CMD ["python", "/app/synapse_cloud_relay.py"]
