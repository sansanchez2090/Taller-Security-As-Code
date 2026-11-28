"""Configuración del laboratorio: los secretos se leen del entorno, nunca del código."""

import os

# El token se inyecta en tiempo de ejecución (variable de entorno, gestor de
# secretos o secreto del orquestador). No hay valor por defecto: si falta, la
# aplicación lo detecta y no arranca con una credencial "de relleno".
APP_API_TOKEN = os.getenv("APP_API_TOKEN")
