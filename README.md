# i3ENET

Read and code selected BMW i3 parameters over ENET directly from macOS. You need Python 3.11 or later and an ENET connection. There are no third-party runtime dependencies.

The tool discovers the gateway, verifies its VIN, checks the selected module's software, and reads fresh originals before coding. Signing keys for the supported profiles are included and selected automatically. See the [wide-display retrofit](#wide-display-retrofit) for a comparison with the original screen.

Use i3ENET at your own risk. The software is provided “as is”, without warranties or guarantees of compatibility, successful coding, or recovery. Vehicle testing was limited to a **2017 BMW i3**. Two of the head-unit writes below remain unverified on a vehicle.

## Supported parameters

| ECU | Parameter path | Values | CAFD | BTLD |
| --- | --- | --- | --- | --- |
| `HU` | `EXBOX/LEGAL_DISCLAIMER_TIME` | `00` disabled, `0A` timeout, `FF` permanent | `00000DED/003.015.041` | `00001ABA/130.026.001` |
| `HU` | `EXBOX/DISPLAY_VARIANTE` | `01` narrow, `02` wide | `00000DED/003.015.041` | `00001ABA/130.026.001` |
| `HU` | `HMI/DISPLAY_SIZE_RESOLUTION` | `00` 6.5-inch/800×480, `02` 10.25-inch/1280×480. **Write unverified on a vehicle.** | `00000DED/003.015.041` | `00001ABA/130.026.001` |
| `HU` | `AUDIO_TUNER_TRAFFIC/SOUND_SIGNAL_SET` | `00` BMW, `01` MINI, `02` Rolls-Royce, `03` BMW i. **Write unverified on a vehicle.** | `00000DED/003.015.041` | `00001ABA/130.026.001` |
| `BDC` | `PfFesMaster/FesHasMode4` | `00` inactive, `01` active | `000017BE/085.010.012` | `00002418/085.010.060` |
| `VSG01` | `VSG Configuration/Last user mode` | `00` no, `01` yes | `00001A79/001.003.001` | `00001A77/001.001.002` |

`HU` is the head-unit role. `VSG01` contains the digit zero. Each coding command's effect is described below.

Support is limited to these exact software profiles and parameter paths. A matching module name or model year alone does not establish compatibility. Broader vehicle coverage, persistence across all power-cycle conditions, and native recovery remain unverified.

## Read

From the checkout, list the Mac’s network interfaces.

```sh
python3 ./i3enet doctor
```

Find the active Ethernet adapter in the `doctor` output. Its IPv4 address must be in `169.254.0.0/16` with subnet mask `255.255.0.0`. Replace the example address below with **the Mac’s ENET address**. The tool discovers the car’s gateway automatically.

```sh
MAC_IP=169.254.10.20
python3 ./i3enet read-vin --ip "$MAC_IP" --live
python3 ./i3enet read-block --ecu HU \
  --parm EXBOX/LEGAL_DISCLAIMER_TIME --ip "$MAC_IP" --live
python3 ./i3enet read-block --ecu BDC \
  --parm PfFesMaster/FesHasMode4 --ip "$MAC_IP" --live
python3 ./i3enet read-block --ecu VSG01 \
  --parm 'VSG Configuration/Last user mode' --ip "$MAC_IP" --live
```

Quote parameter paths containing spaces. Add `--json` for structured reports. Omit `--live` to preview a read or coding command without loading keys or contacting the car.

## Code

Use a parked, awake car with exclusive diagnostic access and an established recovery option. You confirm these conditions at the terminal. The tool cannot check them.

i3ENET captures the complete originals and stops before authentication or writing if the selected value is already set or an optional `--expect` check fails. Otherwise, review the current and proposed values at the terminal. Type `CODE HEADUNIT`, `CODE BDC` or `CODE VSG01` at the prompt to approve the change.

After approval, i3ENET authenticates with a fresh ECU seed, writes the complete selected profile, activates it and verifies every coding group, signature and applicable metadata.

### Wide-display retrofit

[![BMW i3 dashboard with the installed wide display showing the iDrive menu above the original, unlit display](docs/display-annotated.jpg)](docs/display-comparison.jpg)

*The wider screen is installed and running iDrive. The original is in front for comparison. [View the full-resolution photo without labels](docs/display-comparison.jpg).*

On this 2017 i3, changing only `EXBOX/DISPLAY_VARIANTE` from `01` to `02` was enough. The head unit restarted, the complete readback passed, and the owner confirmed the wider display worked with `HMI/DISPLAY_SIZE_RESOLUTION` still at `00`.

```sh
python3 ./i3enet --ecu HU \
  --parm EXBOX/DISPLAY_VARIANTE --value 02 --ip "$MAC_IP" --live
```

Use `01` for the narrow layout. **Leave a working resolution setting unchanged.** Writing `HMI/DISPLAY_SIZE_RESOLUTION` separately remains unverified on a vehicle.

### Other coding examples

**Disable the iDrive startup disclaimer.** This sets the head unit's `LEGAL_DISCLAIMER_TIME` to `00`, removing the legal notice shown when iDrive starts. Use `0A` for a notice with a timeout or `FF` for a permanent startup notice.

```sh
python3 ./i3enet --ecu HU \
  --parm EXBOX/LEGAL_DISCLAIMER_TIME --value 00 --ip "$MAC_IP" --live
```

**Select Rolls-Royce warning chimes.** The mapping for `02` comes from the software definitions. **The write and audible effect remain unverified on a vehicle.** The command writes all eight head-unit groups and restarts the head unit.

```sh
python3 ./i3enet --ecu HU \
  --parm AUDIO_TUNER_TRAFFIC/SOUND_SIGNAL_SET \
  --value 02 --ip "$MAC_IP" --live
```

**Enable SPORT mode.** This sets the BDC's `FesHasMode4` flag to `01`, enabling SPORT in the driving-mode selection. Use `00` to disable the flag.

```sh
python3 ./i3enet --ecu BDC \
  --parm PfFesMaster/FesHasMode4 --value 01 --ip "$MAC_IP" --live
```

**Remember the pedestrian-sound setting.** This sets VSG01's `Last user mode` to `01`, enabling memory of the last selected acoustic pedestrian protection setting, including off. Use `00` to disable this memory.

```sh
python3 ./i3enet --ecu VSG01 \
  --parm 'VSG Configuration/Last user mode' --value 01 --ip "$MAC_IP" --live
```

### Interpreting the result

- **Requested** shows the value you asked for. It does not confirm a change. **Current** means the selected value was already set.
- A terminal ECU rejection during session preparation or coding reports the failed stage and negative response code (NRC). If the sequence stops before reset, expect no head-unit restart.
- Check `transaction_complete` in the JSON report. If `readback_verified` is true but `transaction_complete` is false, the vehicle returned the expected data and a local step failed. Review the reported reason before taking further action. Check the vehicle’s behavior separately.

There are no automatic retries or restoration attempts. A stopped transaction can leave partial changes. Retain its journal before taking recovery action. The [protocol](docs/protocol.md) describes the head unit’s default-session checks and the complete transaction.

## Signing and local data

The six bundled AS authentication and NCDS coding keys are public, unencrypted reference material for the listed software profiles. They are independent of the VIN. Fresh original-signature verification and ECU authentication still gate each write. No reference archive or external installation is needed.

Keep local overrides outside the checkout and pass `--keys /path/to/keys.json`. Follow the [bundled configuration schema](src/i3enet/data) with the exact module/CAFD/BTLD and separate AS and NCDS PEM files and SHA-256 hashes. Unencrypted RSA PKCS#1 and PKCS#8 PEM are supported. Local configurations and key files require mode `0600`, their containing directories `0700`, and no links. An override does not expand supported software or parameter paths.

Live commands save originals and journals in `private/` under the **current working directory**. These files can contain the full VIN and other vehicle data. This checkout ignores `private/` at every depth and excludes captures from distributions. When running elsewhere, check that directory’s own sharing and backup settings. Public reports mask the VIN but may contain local paths. Review them before sharing.

## Development

```sh
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src python3 -B -m unittest discover -s tests
```

Tests use synthetic vehicle exchanges and offline signing checks. They do not contact a car.

The [MIT license](LICENSE) covers the project source and documentation. See [NOTICE](NOTICE) for the separately sourced signing files.
