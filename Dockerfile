FROM python:3.11-slim

# Aplica los parches de seguridad de Debian publicados después de la imagen base.
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
# setuptools/wheel no se necesitan en tiempo de ejecución y su copia vendorizada
# arrastra CVE (jaraco.context, wheel): se retiran tras instalar dependencias.
RUN pip install --no-cache-dir -r requirements.txt \
    && pip uninstall -y setuptools wheel

COPY src/ ./src/
ENV PYTHONUNBUFFERED=1

# Ejecutar sin privilegios de root.
RUN useradd --system --uid 10001 --no-create-home appuser
USER appuser

CMD ["python", "src/app.py"]
