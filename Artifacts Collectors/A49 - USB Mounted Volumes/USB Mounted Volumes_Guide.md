[USB Mounted Volumes_Guide.md](https://github.com/user-attachments/files/35868495/USB.Mounted.Volumes_Guide.md)
# A49 USB Mounted Volumes

Source: <A08 SYSTEM hive>\\ControlSet001\\Enum\\USBSTOR (A10-style)

&#x20;       <A08 SYSTEM hive>\\MountedDevices (A50-style)

Method: python-registry reads saved hive; substring serial match

&#x20;       correlates USB devices with their mount entries

Privilege: Administrator (for A08 acquisition)

Output: USB Mounted Volumes_Output/USB Mounted Volumes_Output.json
Hash and timestamp report (launcher): USB Mounted Volumes_Hash & Timestamp Report.json


Prerequisite: This collector runs A08 - Registry Hives quietly first, then
verifies the required saved hive using its manifest, size, SHA-256, registry
signature, and parser readability. It uses A08's configured output folder;
missing or invalid exports stop collection with an error.

Validation: See the artifact-specific interpretation and validation steps below. Prior-run counts and screenshots are illustrative only; compare with the current host and collection time.

Limits: Correlation is a substring serial match, not an authoritative

&#x20;       Windows PnP association. Entries without matching serials stay

&#x20;       unresolved. Drive letters can be reassigned; USB device instance

&#x20;       IDs may lack globally-unique serials. A matching mount does not

&#x20;       prove data was accessed. Unresolved entries preserved separately.

## Understanding and validating A49 results

### Detailed field reading and validation workflow

`usb_devices` are parsed USBSTOR instances; mount entries and `links` are separate data. Read `device_count`, `mount_entry_count`, `correlation_count`, and `unresolved_usb_volumes` independently. Each link's `drive_or_volume`, `device_instance_id`, `association_basis`, and `confidence` explain how a candidate relation was made. A substring serial association is heuristic and can collide; raw value names/bytes and decoded data are the supporting evidence. `container_id`/`parent_id_prefix` may help distinguish device relationships but are not universal identifiers.

Validate that the selected SYSTEM hive/control set is the same A08 export; inspect its `Enum\USBSTOR` and `MountedDevices` keys with a read-only parser. Reconcile counts and every linked/unresolved volume with the underlying arrays. Do not promote low-confidence links to definitive physical-device attribution. These are retained registry mappings and do not establish present attachment, exact arrival/removal times, or user identity.


From the suite root, check JSON syntax with the shared environment: `".venv\Scripts\python.exe" -m json.tool "<selected-output-folder>\USB Mounted Volumes_Output.json"` (replace the placeholder with the actual default or custom output directory).

`USB Mounted Volumes_Output.json` combines SYSTEM-hive USBSTOR instances and MountedDevices values. Read `device_count`, `mount_entry_count`, `correlation_count`, `usb_devices`, `links`, and `unresolved_usb_volumes`. Each link's `device_instance_id`, `drive_or_volume`, `association_basis`, and `confidence` explain the candidate relation; raw/decoded mount fields show its basis. Serial substring matching is heuristic, not authoritative identity.

Validate the A08 SYSTEM hive/control set, compare USB instances and mount values with their registry branches in a read-only parser, and reconcile array counts. Review unresolved entries and confidence. These are retained historical mappings; a correlation does not prove current attachment or an exact connection time.
