#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PATH="$HOME/.cargo/bin:$PATH"
export DEVELOPER_DIR="${DEVELOPER_DIR:-/Applications/Xcode.app/Contents/Developer}"

echo "==> Building Sieve Safari Web Extension bundle..."
cd "$ROOT_DIR"
pnpm --filter @sieve/extension build:safari

if [ -f "lists/upstream/easylist.txt" ]; then
  echo "==> Exporting full Safari Content Blocker JSON (up to 150,000 rules)..."
  cargo run --release -p sieve-filter-cli -- safari-export \
    --input lists/starter-rules.txt \
    --input lists/upstream/easylist.txt \
    --input lists/upstream/easyprivacy.txt \
    --input lists/upstream/ublock-filters.txt \
    --input lists/custom-overrides.txt \
    --output packages/extension/dist/safari/blockerList.json
else
  echo "==> Exporting starter Safari Content Blocker JSON..."
  cargo run --release -p sieve-filter-cli -- safari-export \
    --input lists/starter-rules.txt \
    --output packages/extension/dist/safari/blockerList.json
fi

BUNDLE_ID="${BUNDLE_ID:-dev.squaredorito.sieve}"

echo "==> Generating iOS Safari Web Extension Xcode project in ios/Sieve (bundle ID: $BUNDLE_ID)..."
if ! xcrun safari-web-extension-converter \
  packages/extension/dist/safari \
  --project-location "$ROOT_DIR/ios" \
  --app-name "Sieve" \
  --bundle-identifier "$BUNDLE_ID" \
  --ios-only \
  --swift \
  --no-open \
  --force; then
  echo ""
  echo "If Xcode prompted for its license agreement, run once:"
  echo "  sudo xcodebuild -license accept"
  echo "Then re-run: pnpm safari:ios"
  exit 1
fi

echo ""
echo "Done! Open ios/Sieve/Sieve.xcodeproj in Xcode, select your iPhone + Personal Team signing, and hit Run."
echo "Then on iPhone: Settings -> Safari -> Extensions -> Sieve -> Allow."
