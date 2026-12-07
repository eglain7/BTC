# BTCname: Analisis Forense PE

on:
  push:
    branches: [ main ]
    paths:
      - '**.exe'
      - 'analizar_btc.py'
      - '.github/workflows/analizar.yml'
  workflow_dispatch:

permissions:
  contents: write

jobs:
  analizar-binario:
    runs-on: ubuntu-latest
    steps:
      - name: Descargar repositorio
        uses: actions/checkout@v4

      - name: Configurar Python
        uses: actions/setup-python@v5
        with:
          python-version: '3.11'

      - name: Instalar dependencias
        run: pip install pefile

      - name: Ejecutar análisis y actualizar README.md
        run: |
          python analizar_btc.py > reporte_forense.txt
          {
            echo "# Análisis Forense de Ejecutables PE (BTC)"
            echo ""
            echo "Última actualización automática:"
            echo ""
            echo '```text'
            cat reporte_forense.txt
            echo '```'
          } > README.md

      - name: Guardar resultados en README.md
        run: |
          git config user.name "github-actions[bot]"
          git config user.email "41898282+github-actions[bot]@users.noreply.github.com"
          git add README.md
          git diff --staged --quiet || git commit -m "Actualizar reporte forense en README.md"
          git push