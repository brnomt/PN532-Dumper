#!/usr/bin/env python3
import serial
import time
import sys
from adafruit_pn532.uart import PN532_UART
from adafruit_pn532.adafruit_pn532 import MIFARE_CMD_AUTH_A

# ================================
# PN532 SETTINGS
# ================================
PORT = "COM5"
BAUD = 115200

# Force 4K Mifare Classic layout (40 sectors)
FORCE_4K = False

# ================================
# LOAD KEYS FROM FILE
# Format per line:
# sector, keyA_hex, keyB_hex (optional, although, not used)
# Example:
# 0, FFFFFFFFFFFF,
# 1, a12a23a34a45, B0B1B2B3B4B5
# 2, 000102030405, 010203040506
# 3, ABABABABABAB,
# 4, 1234567890Ab,
# ================================
def load_keys(filepath="./keys.txt"):
    keys = {}
    try:
        with open(filepath, "r") as f:
            for lineno, line in enumerate(f, start=1):
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = [p.strip() for p in line.split(",")]
                try:
                    sector = int(parts[0])
                except ValueError:
                    print(f"[!] Line {lineno}: invalid sector -> '{parts[0]}' (skipping)")
                    continue
                if len(parts) < 2:
                    print(f"[!] LLine {lineno}: missing Key A (skipping)")
                    continue
                key_a_hex = parts[1].replace("0x", "").replace(" ", "")
                if len(key_a_hex) != 12:
                    print(f"[!] LLine {lineno}: KeyA with invalid length ('{key_a_hex}') (expected 12 hex) -> skipping")
                    continue
                try:
                    key_a = bytes.fromhex(key_a_hex)
                except Exception as e:
                    print(f"[!] LLine {lineno}: error parsing KeyA: {e} (skipping)")
                    continue
                keys[sector] = key_a
    except FileNotFoundError:
        print(f"[-] Keys file not found: {filepath}")
    return keys


# ================================
# DETERMINE LAYOUT (1K vs 4K)
# ================================
def determine_layout(keys):
    if FORCE_4K:
        return [4] * 32 + [16] * 8  # 40 sectors
    # if any key indicates sector >= 32, assume 4K
    if any(sector >= 32 for sector in keys.keys()):
        return [4] * 32 + [16] * 8
    # default to classic 1K (16 sectors of 4 blocks)
    return [4] * 16


# ================================
# GENERATE BLOCK ORDER (linear numbering)
# ================================
def get_mfc_block_order(sector_layout):
    order = []
    base = 0
    for blocks in sector_layout:
        for i in range(blocks):
            order.append(base + i)
        base += blocks
    return order


# ================================
# READ BLOCK AUTHENTICATING WITH KEY A
# ================================
def read_block(pn532, uid, block_number, key_a):
    try:
        ok = pn532.mifare_classic_authenticate_block(uid, block_number, MIFARE_CMD_AUTH_A, key_a)
    except Exception as e:
        print(f"[!] Exception during authenticate_block({block_number}): {e}")
        return None
    if not ok:
        print(f"[!] Error authenticating block {block_number}")
        return None
    try:
        data = pn532.mifare_classic_read_block(block_number)
    except Exception as e:
        print(f"[!] Exception reading block {block_number}: {e}")
        return None
    return data


# ================================
# MAIN
# ================================
def main():
    print("[*] Starting PN532...")
    try:
        ser = serial.Serial(PORT, baudrate=BAUD, timeout=1)
    except Exception as e:
        print(f"[-] Could not open serial port {PORT}: {e}")
        return

    try:
        pn532 = PN532_UART(ser, debug=False)
    except Exception as e:
        print(f"[-] Error initializing PN532_UART: {e}")
        ser.close()
        return

    try:
        pn532.SAM_configuration()
    except Exception as e:
        print(f"[!] Warning: SAM_configuration failed: {e} (continuing)")

    print("[*] Loading keys...")
    keys = load_keys("keys.txt")
    if not keys:
        print("[*] No keys found in keys.txt. Using FFFFFFFFFFFF for all sectors.")

    sector_layout = determine_layout(keys)
    total_sectors = len(sector_layout)
    total_blocks = sum(sector_layout)
    print(f"[*] Using layout: {total_sectors} sectors, {total_blocks} blocks total")

    print("[*] Approach a card...")
    uid = None
    try:
        while uid is None:
            uid = pn532.read_passive_target(timeout=0.5)
    except KeyboardInterrupt:
        print("\n[-] Interrupted by user")
        ser.close()
        return
    except Exception as e:
        print(f"[-] Error reading tag: {e}")
        ser.close()
        return

    if uid is None:
        print("[-] No UID detected")
        ser.close()
        return

    print(f"[OK] UID detected: {uid.hex()}")
    # Create dump buffer
    dump_data = bytearray()

    block_order = get_mfc_block_order(sector_layout)

    # ================================
    # READ ALL BLOCKS
    # ================================
    for block in block_order:
        # Determine which sector this block belongs to (recalculate)
        running = 0
        sector = 0
        for idx, blocks in enumerate(sector_layout):
            if running + blocks > block:
                sector = idx
                break
            running += blocks

        if sector in keys:
            key_a = keys[sector]
        else:
            # If there is no key for that sector, use FF.. by default
            key_a = bytes.fromhex("FFFFFFFFFFFF")
            print(f"[!] No Key A for sector {sector}, using FFFFFFFFFFFF (block {block})")

        print(f"[*] Reading sector {sector}, block {block}")
        data = read_block(pn532, uid, block, key_a)
        if data is None:
            # if it fails, save 16 bytes of 00 to maintain offset
            data = bytes([0x00] * 16)
        dump_data.extend(data)
        # small delay to avoid overwhelming the PN532
        time.sleep(0.05)

    # ================================
    # SAVE FILE
    # ================================
    filename = "card_dump.mfd"
    try:
        with open(filename, "wb") as f:
            f.write(dump_data)
    except Exception as e:
        print(f"[-] Error saving dump: {e}")
    else:
        print(f"[OK] Dump saved as {filename}")
        print(f"Size: {len(dump_data)} bytes")

    # Close serial port
    ser.close()


if __name__ == "__main__":
    main()
