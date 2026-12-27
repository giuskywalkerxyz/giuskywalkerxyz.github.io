#!/bin/sh
# Copy the latest resume PDFs into /public and render the previews shown on the About page.
# Usage: npm run resume   (needs poppler and ImageMagick)
set -eu
SRC="${1:-$HOME/Documents/Career}"
OUT="$(cd "$(dirname "$0")/.." && pwd)/public"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
render() {
  cp "$SRC/$1" "$OUT/$2.pdf"
  pdftoppm -r 194 -png -singlefile "$OUT/$2.pdf" "$TMP/$2"
  magick "$TMP/$2.png" -resize 1600x -strip -quality 82 "$OUT/$2.webp"
}
render giulliano_amaral_eu.pdf giulliano-amaral-resume
render giulliano_amaral_brasil.pdf giulliano-amaral-curriculo
