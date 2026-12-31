# WiFi provisioning fix

## Summary

The WiFi provisioning fix separates BLE pairing failures from WiFi provisioning
failures and carries optional access-point information through setup and
reconfigure flows.

## Changes

- Added an optional BSSID field to initial setup and reconfigure.
- Added BSSID format validation and validation errors for malformed values.
- Passed SSID, password, and BSSID from the config flow into BLE pairing and
  soft re-provisioning.
- Added the BSSID to the config-net packet builder.
- Added separate pairing results for invalid credentials, missing devices,
  connection failures, and WiFi join timeouts.
- Added user-facing strings for provisioning failures and added WiFi-specific
  status logging.
- Kept the upstream Guardian/D5 V2 guard: those stations must not receive
  WiFi credentials through the BLE flow.

## Reconfigure behavior

Leave "Re-run BLE pairing" unchecked to send only new WiFi credentials to an
already paired station. Enable it to run the full claim sequence again.

## Upstream comparison

The original `acalcutt/oupes-mega-ble-hass` repository has a separate
`wifi-proxy` branch with WiFi provisioning and BSSID support. It was not merged
into upstream `main` at the time of this sync, and the fork fix is not present
on upstream `main`.

This branch combines the newer upstream codebase with the fork fix. Existing
upstream pairing, reconfigure, and error handling remain authoritative where
they overlap with the older fork implementation.
