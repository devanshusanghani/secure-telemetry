#!/usr/bin/env bash
# Render every SysML-style PlantUML view to SVG.
#   PLANTUML_JAR=/path/to/plantuml.jar bash tools/render_sysml.sh
set -euo pipefail
cd "$(dirname "$0")/.."
: "${PLANTUML_JAR:?set PLANTUML_JAR to plantuml.jar (github.com/plantuml/plantuml releases)}"
mkdir -p docs/sysml/rendered
for f in docs/sysml/diagrams/*.puml; do
  java -jar "$PLANTUML_JAR" -tsvg -o ../rendered "$f"
  echo "rendered $f"
done
