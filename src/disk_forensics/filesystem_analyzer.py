"""Read-only partition table and FAT12/FAT16/FAT32 filesystem analyzer."""

from __future__ import annotations

import struct
from pathlib import Path
from typing import Any, Dict, List, Optional

from src.disk_forensics.hash_verifier import DiskImageError


def _decode_dos_datetime(date_val: int, time_val: int) -> Optional[str]:
    """Decode MS-DOS 16-bit date and time into an ISO-like string."""
    if date_val == 0:
        return None
    year = ((date_val >> 9) & 0x7F) + 1980
    month = (date_val >> 5) & 0x0F
    day = date_val & 0x1F
    hour = (time_val >> 11) & 0x1F
    minute = (time_val >> 5) & 0x3F
    second = (time_val & 0x1F) * 2
    if not (1 <= month <= 12 and 1 <= day <= 31):
        return None
    return f"{year:04d}-{month:02d}-{day:02d} {hour:02d}:{minute:02d}:{second:02d}"


def analyze_partition_table(image_bytes: bytes) -> Dict[str, Any]:
    """Inspect MBR/VBR to determine partition layout or raw superfloppy volume."""
    if len(image_bytes) < 512:
        raise DiskImageError("Disk image is smaller than 512 bytes; cannot read boot sector.")

    sig = image_bytes[510:512]
    if sig != b"\x55\xaa":
        raise DiskImageError(f"Invalid boot sector signature: {sig.hex()}")

    oem_name = image_bytes[3:11].decode("ascii", errors="replace").strip()
    fs_hint_12_16 = image_bytes[54:62].decode("ascii", errors="replace").strip()
    fs_hint_32 = image_bytes[82:90].decode("ascii", errors="replace").strip()

    # Check if sector 0 is a direct FAT Volume Boot Record (VBR)
    is_direct_fat = fs_hint_12_16.startswith("FAT") or fs_hint_32.startswith("FAT")

    partitions: List[Dict[str, Any]] = []
    if not is_direct_fat:
        for idx in range(4):
            off = 446 + idx * 16
            entry = image_bytes[off : off + 16]
            ptype = entry[4]
            lba_start, sectors = struct.unpack("<II", entry[8:16])
            if ptype != 0 and sectors > 0:
                partitions.append(
                    {
                        "partition_number": idx + 1,
                        "type_hex": f"0x{ptype:02X}",
                        "start_lba": lba_start,
                        "offset_bytes": lba_start * 512,
                        "sectors": sectors,
                        "size_bytes": sectors * 512,
                    }
                )

    if partitions:
        layout_type = "MBR Partitioned"
    elif is_direct_fat:
        layout_type = "Unpartitioned Raw Volume (Superfloppy VBR)"
        partitions.append(
            {
                "partition_number": 1,
                "type_hex": "N/A (Direct VBR)",
                "start_lba": 0,
                "offset_bytes": 0,
                "sectors": len(image_bytes) // 512,
                "size_bytes": len(image_bytes),
            }
        )
    else:
        layout_type = "Unknown / Raw"

    return {
        "layout_type": layout_type,
        "boot_signature": sig.hex(),
        "oem_name": oem_name,
        "partition_count": len(partitions),
        "partitions": partitions,
    }


def parse_fat_filesystem(image_path: Path, offset_bytes: int = 0) -> Dict[str, Any]:
    """Parse FAT12/FAT16 BPB metadata and root directory entries in read-only mode."""
    path = Path(image_path)
    if not path.exists():
        raise DiskImageError(f"Disk image not found: {path}")

    img = path.read_bytes()
    partition_info = analyze_partition_table(img)

    vbr = img[offset_bytes : offset_bytes + 512]
    if len(vbr) < 512:
        raise DiskImageError("Truncated VBR at specified partition offset.")

    (
        bytes_per_sec,
        sec_per_clus,
        res_sec,
        num_fats,
        root_ents,
        tot_sec_16,
        media,
        fat_sz_16,
    ) = struct.unpack("<HBHBHHBH", vbr[11:24])

    if bytes_per_sec == 0 or sec_per_clus == 0:
        raise DiskImageError("Invalid FAT BPB: bytes_per_sector or sectors_per_cluster is 0.")

    fs_type = vbr[54:62].decode("ascii", errors="replace").strip() or "FAT"
    oem_name = vbr[3:11].decode("ascii", errors="replace").strip()
    volume_label = vbr[43:54].decode("ascii", errors="replace").strip()

    fat_start = offset_bytes + res_sec * bytes_per_sec
    root_dir_start = fat_start + (num_fats * fat_sz_16 * bytes_per_sec)
    root_dir_secs = (root_ents * 32 + bytes_per_sec - 1) // bytes_per_sec
    data_start = root_dir_start + root_dir_secs * bytes_per_sec

    entries: List[Dict[str, Any]] = []
    for idx in range(root_ents):
        ent_off = root_dir_start + idx * 32
        ent = img[ent_off : ent_off + 32]
        if len(ent) < 32 or ent[0] == 0x00:
            break
        attr = ent[11]
        if attr == 0x0F:
            continue  # Skip VFAT Long File Name entries

        is_deleted = ent[0] == 0xE5
        is_volume_label = bool(attr & 0x08)
        is_dir = bool(attr & 0x10)

        raw_name = ent[0:8]
        if is_deleted:
            name_part = "?" + raw_name[1:].decode("ascii", errors="replace").rstrip()
        else:
            name_part = raw_name.decode("ascii", errors="replace").rstrip()
        ext_part = ent[8:11].decode("ascii", errors="replace").rstrip()
        filename = f"{name_part}.{ext_part}" if ext_part else name_part

        create_time, create_date = struct.unpack("<HH", ent[14:18])
        mod_time, mod_date = struct.unpack("<HH", ent[22:26])
        start_cluster = struct.unpack("<H", ent[26:28])[0]
        file_size = struct.unpack("<I", ent[28:32])[0]

        cluster_offset_bytes = (
            data_start + (start_cluster - 2) * sec_per_clus * bytes_per_sec
            if start_cluster >= 2
            else None
        )

        entries.append(
            {
                "entry_index": idx,
                "directory_offset_bytes": ent_off,
                "filename": filename,
                "status": "DELETED" if is_deleted else "VISIBLE",
                "is_deleted": is_deleted,
                "is_directory": is_dir,
                "is_volume_label": is_volume_label,
                "attributes_hex": f"0x{attr:02X}",
                "start_cluster": start_cluster,
                "data_offset_bytes": cluster_offset_bytes,
                "size_bytes": file_size,
                "created_at": _decode_dos_datetime(create_date, create_time),
                "modified_at": _decode_dos_datetime(mod_date, mod_time),
            }
        )

    return {
        "partition_info": partition_info,
        "filesystem": {
            "type": fs_type,
            "oem_name": oem_name,
            "volume_label": volume_label,
            "bytes_per_sector": bytes_per_sec,
            "sectors_per_cluster": sec_per_clus,
            "cluster_size_bytes": bytes_per_sec * sec_per_clus,
            "reserved_sectors": res_sec,
            "num_fats": num_fats,
            "root_entries_max": root_ents,
            "total_sectors": tot_sec_16,
            "sectors_per_fat": fat_sz_16,
            "fat_offset_bytes": fat_start,
            "root_dir_offset_bytes": root_dir_start,
            "data_offset_bytes": data_start,
        },
        "entries": entries,
    }
