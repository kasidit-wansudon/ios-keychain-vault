#!/bin/sh
# Builds the demo for the iOS Simulator and runs it there. The keychain entitlement is linked into the
# binary, which is where the Simulator looks for it; no signing identity is needed.
#
# Usage: Demo/run.sh [--face-id] [simulator UDID]     (default: a booted simulator, else the first iPhone)
# --face-id also reads a protected value: it enrolls a simulated face, shows it to the prompt, and
# afterwards sets the enrollment back to what it was.
set -eu
cd "$(dirname "$0")/.."

face=
if [ "${1:-}" = --face-id ]; then face=--face-id; shift; fi
device=${1:-$(xcrun simctl list devices booted | sed -nE 's/.*\(([0-9A-F-]{36})\) \(Booted\).*/\1/p' | head -1)}
[ -n "$device" ] || device=$(xcrun simctl list devices available | sed -nE 's/^ *iPhone.*\(([0-9A-F-]{36})\).*/\1/p' | head -1)
[ -n "$device" ] || { echo "No iPhone simulator installed." >&2; exit 1; }

mkdir -p .build
xcrun derq query -f xml -i Demo/demo.entitlements -o .build/demo.entitlements.der --raw
set -- --triple "$(uname -m)-apple-ios16.0-simulator" --sdk "$(xcrun --sdk iphonesimulator --show-sdk-path)" --scratch-path .build/simulator \
    -Xlinker -sectcreate -Xlinker __TEXT -Xlinker __entitlements -Xlinker "$PWD/Demo/demo.entitlements" \
    -Xlinker -sectcreate -Xlinker __TEXT -Xlinker __ents_der -Xlinker "$PWD/.build/demo.entitlements.der"
swift build --product vault-demo "$@"
binary=$(swift build --show-bin-path "$@")/vault-demo

boots= enrolled= helper=
notify() { xcrun simctl spawn "$device" notifyutil "$@"; }
clean_up() {
    [ -z "$helper" ] || { kill "$helper"; wait "$helper"; } 2>/dev/null || true
    if [ -n "$enrolled" ]; then
        notify -s com.apple.BiometricKit.enrollmentChanged "$enrolled"
        notify -p com.apple.BiometricKit.enrollmentChanged >/dev/null
    fi
    [ -z "$boots" ] || xcrun simctl shutdown "$device"
}
trap clean_up EXIT

if ! xcrun simctl list devices booted | grep -q "$device"; then xcrun simctl boot "$device"; boots=yes; fi
xcrun simctl bootstatus "$device" >/dev/null

if [ -n "$face" ]; then
    enrolled=$(notify -g com.apple.BiometricKit.enrollmentChanged | awk '{ print $NF }')
    notify -s com.apple.BiometricKit.enrollmentChanged 1
    notify -p com.apple.BiometricKit.enrollmentChanged >/dev/null
    while sleep 1; do notify -p com.apple.BiometricKit_Sim.pearl.match >/dev/null; done &
    helper=$!
fi
xcrun simctl spawn "$device" "$binary" $face
