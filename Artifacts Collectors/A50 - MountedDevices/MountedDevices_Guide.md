[Uploading MountedDevices_Guide.md…]()
# A50 MountedDevices



\## Purpose

Collects volume and drive-letter mappings from the SYSTEM hive.



\## Source

HKLM\\SYSTEM\\MountedDevices



\## Method

Python winreg, REG\_BINARY values saved as hex.



\## Privilege

Administrator (SYSTEM hive is protected).



\## Output

MountedDevices_Output.json (registry value names and raw binary data)



\## Validation

Compare representative values with the MountedDevices key in the same
SYSTEM hive using a read-only registry viewer; do not assume raw binary
bytes are directly readable text. Current value names and counts vary.



\## Limitations

\- Drive letters (C:, D:) store raw DMIO binary signatures, not text.

\- USB and Volume GUID entries are UTF-16 device paths.

\- Includes non-USB volumes (CD-ROM, VeraCrypt, etc.).

\- Registry retains history of all previously mounted volumes,

&#x20; not just currently attached devices.

\- Some portable devices use MTP and do not receive a drive letter;

&#x20; MountedDevices therefore does not enumerate every connected device.

\- Drive letters can be reassigned; Volume GUIDs are the stable identity.

## Understanding and validating A50 results

### Detailed field reading and validation workflow

`value_name` identifies a mounted-device mapping, commonly a drive-letter name or `Volume{GUID}`. `type` is the Windows registry type; `raw_len` is the number of bytes and `raw_hex` preserves those bytes in a readable hexadecimal representation. Binary payload formats vary: drive-letter signatures may be DMIO data, and some device paths are UTF-16. The JSON's `count` is returned registry values, not connected physical devices.

Validate by comparing selected value names, registry types, lengths, and raw bytes with `HKLM\SYSTEM\MountedDevices` in the same SYSTEM hive using a read-only registry viewer. Decode only formats supported by the guide, preserving the original hex. A drive letter can be reassigned and this key retains historical values; a value does not prove a drive is connected now or that it was USB. MTP devices often have no drive-letter mapping.


From the suite root, check JSON syntax with the shared environment: `".venv\Scripts\python.exe" -m json.tool "<selected-output-folder>MountedDevices_Output.json"` (replace the placeholder with the actual default or custom output directory).

`MountedDevices_Output.json` records `HKLM\\SYSTEM\\MountedDevices` values. For each record, read `value_name`, registry `type`, `raw_len`, and `raw_hex`; `status`, `key`, `utc`, and `count` summarize collection. Binary formats differ: drive-letter values can be DMIO signatures, while USB/volume mappings may contain UTF-16 paths. Do not treat every byte sequence as text.

Validate JSON/counts, then compare selected value names/types/bytes with the MountedDevices key in the same SYSTEM hive using a read-only viewer. Decode only using the appropriate format and preserve raw hex. The key includes historical and non-USB mappings; drive letters are reusable and do not prove a device is attached now.

Hash and timestamp report (launcher): MountedDevices_Hash & Timestamp Report.json
