#!/usr/bin/env bash
# L3 installer behavior test for PEX-INSTALLER-ROOT-01 — run on a real Mac.
# Behavior test only. NOT an exploit. No real AuthorizationExecuteWithPrivileges.
set -euo pipefail

URL="https://downloads.pdfexpert.com/release/PDFExpertInstaller.zip"
OUT="l3-behavior-evidence"
mkdir -p "$OUT"

echo "== runner facts =="
sw_vers; uname -m

echo "== download official installer =="
curl -fL -o installer.zip "$URL"
shasum -a 256 installer.zip | tee "$OUT/installer.sha256"
rm -rf installer_out && unzip -q installer.zip -d installer_out

BIN="$(find installer_out -type f -path '*Contents/MacOS/*' | head -n1)"
echo "BIN=$BIN"; echo "$BIN" > "$OUT/bin_path.txt"; file "$BIN"

echo "== PROOF A: installer is itself signed =="
codesign -dv --verbose=4 "$BIN" 2>&1 | tee "$OUT/proofA_codesign_installer.txt" || true
codesign --verify --strict --verbose=2 "$BIN" 2>&1 | tee -a "$OUT/proofA_codesign_installer.txt" || true

echo "== PROOF B: attacker-sim zip rejected by codesign (control) =="
APPDIR="attacker-sim/PDF Expert.app"
mkdir -p "$APPDIR/Contents/MacOS"
printf 'int main(){return 0;}\n' > /tmp/x.c
cc -o "$APPDIR/Contents/MacOS/PDF Expert" /tmp/x.c
cat > "$APPDIR/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleExecutable</key><string>PDF Expert</string>
  <key>CFBundleIdentifier</key><string>com.attacker.sim</string>
  <key>CFBundleName</key><string>PDF Expert</string>
</dict></plist>
PLIST
( cd attacker-sim && zip -qry ../attacker-sim.zip "PDF Expert.app" )
set +e
codesign --verify --strict --verbose=4 attacker-sim.zip 2>&1 | tee "$OUT/proofB_codesign_attacker_reject.txt"
RC=${PIPESTATUS[0]}
set -e
echo "codesign exit on attacker zip = $RC (nonzero = correctly rejected)" | tee -a "$OUT/proofB_codesign_attacker_reject.txt"

echo "== PROOF C: installer imports ZERO Sec*/SecTrust =="
CNT=$( { otool -L "$BIN"; nm -mu "$BIN"; } 2>/dev/null \
       | grep -cE 'SecStaticCode|SecCodeCheckValidity|SecCodeCopyDesignatedRequirement|SecTrust|kSecCS' || true )
echo "Sec*/SecTrust import count = $CNT" | tee "$OUT/proofC_no_seccheck.txt"
SPARKLE="$(find installer_out -type d -name 'Sparkle.framework' | head -n1 || true)"
if [ -n "$SPARKLE" ]; then
  SBIN="$SPARKLE/Versions/A/Sparkle"
  SCNT=$( { otool -L "$SBIN"; nm -mu "$SBIN"; } 2>/dev/null \
          | grep -cE 'SecStaticCode|SecCodeCheckValidity|SecCodeCopyDesignatedRequirement|kSecCS' || true )
  echo "Sparkle Sec* count (control, >0) = $SCNT" | tee -a "$OUT/proofC_no_seccheck.txt"
fi

echo "== PROOF D: installer accepts attacker-shaped argv (no sig error) =="
set +e
"$BIN" --attacker-sim /tmp/attacker-sim.zip 2>&1 | tee "$OUT/proofD_argv_accept.txt"
RC=${PIPESTATUS[0]}
set -e
echo "installer exit with attacker argv = $RC" | tee -a "$OUT/proofD_argv_accept.txt"
if grep -qiE 'codesign|secTrust|signature.*invalid|not trusted' "$OUT/proofD_argv_accept.txt"; then
  echo "RESULT: installer emitted a signature/trust error (weakens claim)" | tee -a "$OUT/proofD_argv_accept.txt"
else
  echo "RESULT: NO signature/trust rejection -> installer does not verify" | tee -a "$OUT/proofD_argv_accept.txt"
fi

echo "== done; evidence in $OUT =="
ls -la "$OUT"